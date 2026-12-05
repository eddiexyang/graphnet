package edge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// connIngress receives already-classified connections from the main
// TCP listener. It has no independently bound port or unbounded accept queue.
type connIngress struct {
	address net.Addr
	pending chan net.Conn
	done    chan struct{}
	once    sync.Once
}

func (l *connIngress) Addr() net.Addr { return l.address }
func (l *connIngress) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *connIngress) Accept() (net.Conn, error) {
	select {
	case <-l.done:
		return nil, net.ErrClosed
	case conn := <-l.pending:
		return conn, nil
	}
}

type bufferedConn struct {
	net.Conn
	reader *bufio.Reader
}

// Release an admission slot exactly once. HTTP/1 holds a classifier slot until
// request headers finish or upgrade hijacks the socket.
type ingressConn struct {
	net.Conn
	raw     net.Conn
	release func()
}

func (c *ingressConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

func (c *bufferedConn) Read(raw []byte) (int, error) { return c.reader.Read(raw) }

func (c *bufferedConn) UseKernelWriteBacklog() error {
	return carrier.UseKernelTCPBacklog(c.Conn)
}

// ReceiveWindow reports the kernel's receive buffer of the connection.
func (c *bufferedConn) ReceiveWindow() (int, bool) {
	return carrier.TCPReceiveWindow(c.Conn)
}

// Only the read side has buffered admission bytes. Gather writes can use the
// underlying connection without flattening ciphertext or bypassing its writer.
func (c *bufferedConn) WriteBuffers(parts net.Buffers) (int64, error) {
	return parts.WriteTo(c.Conn)
}

func (m *Manager) startHTTP() {
	m.webListener = &connIngress{address: m.listener.Addr(), pending: make(chan net.Conn), done: make(chan struct{})}
	m.webServer = &http.Server{
		Handler:           http.HandlerFunc(m.acceptWebSocket),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       10 * time.Second,
		MaxHeaderBytes:    8192,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if ic, ok := c.(*ingressConn); ok {
				if ic.raw != nil {
					ctx = context.WithValue(ctx, wsRawConnKey{}, ic.raw)
				}
			}
			return ctx
		},
	}
	m.webServer.SetKeepAlivesEnabled(false)
	m.webServer.ConnState = func(conn net.Conn, state http.ConnState) {
		if state == http.StateActive || state == http.StateClosed || state == http.StateHijacked {
			conn.(*ingressConn).release()
		}
	}
	m.wg.Add(1)
	go func() { defer m.wg.Done(); m.webServer.Serve(m.webListener) }()
}

func (m *Manager) classify(conn net.Conn) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		conn.Close()
		return
	}
	select {
	case m.sniffSlots <- struct{}{}:
	default:
		m.mu.Unlock()
		conn.Close()
		return
	}
	m.pending[conn] = true
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		defer func() { m.mu.Lock(); delete(m.pending, conn); m.mu.Unlock() }()
		release := sync.OnceFunc(func() { <-m.sniffSlots })
		transferred := false
		defer func() {
			if !transferred {
				conn.Close()
				release()
			}
		}()
		ctx, cancel := context.WithTimeout(m.ctx, 10*time.Second)
		defer cancel()
		stop := context.AfterFunc(ctx, func() { conn.Close() })
		defer stop()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		reader := bufio.NewReaderSize(conn, 4096)
		var current net.Conn = &bufferedConn{Conn: conn, reader: reader}
		if first, err := reader.Peek(4); err == nil && wire.IsHTTP(first) {
			// A WebSocket upgrade, direct or through a proxy that ended TLS.
			conn.SetReadDeadline(time.Time{})
			if !stop() {
				return
			}
			select {
			case m.webListener.pending <- &ingressConn{Conn: current, raw: conn, release: release}:
				transferred = true
			case <-ctx.Done():
			case <-m.webListener.done:
			}
			return
		}
		conn.SetReadDeadline(time.Time{})
		if !stop() {
			return
		}
		link, err := carrier.NewStream(current, false).Accept(ctx)
		if err != nil {
			return
		}
		transferred = true
		release()
		m.accept(link, model.TCP)
	}()
}

func (m *Manager) allowsEndpoint(kind model.Transport, path string) bool {
	allowed := false
	m.mu.Lock()
	if !m.closed {
		for _, g := range m.edges {
			for _, endpoint := range g.policy.Load().endpoints {
				if endpoint.Source != model.Manual || endpoint.Transport != kind {
					continue
				}
				parsed, _ := url.Parse(endpoint.URL)
				if carrier.WebSocketPath(parsed) == path {
					allowed = true
					break
				}
			}
			if allowed {
				break
			}
		}
	}
	m.mu.Unlock()
	return allowed
}

func (m *Manager) acceptTCP() {
	defer m.wg.Done()
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			return
		}
		m.classify(conn)
	}
}
func (m *Manager) acceptUDP() {
	defer m.wg.Done()
	for {
		conn, err := m.udp.Accept(m.ctx)
		if err != nil {
			return
		}
		m.accept(conn, model.UDP)
	}
}
func (m *Manager) acceptQUIC() {
	defer m.wg.Done()
	for {
		conn, err := m.quic.Accept(m.ctx)
		if err != nil {
			return
		}
		m.accept(conn, model.QUIC)
	}
}
func (m *Manager) accept(conn carrier.Conn, kind model.Transport) {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		conn.Close()
		return
	}
	select {
	case m.acceptSlots <- struct{}{}:
	default:
		m.mu.Unlock()
		conn.Close()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		defer func() { <-m.acceptSlots }()
		ctx, cancel := context.WithTimeout(m.ctx, 12*time.Second)
		defer cancel()
		var channel *link.NoiseChannel
		var err error
		if q, ok := conn.(*carrier.QUIC); ok {
			channel = link.QUICChannel(q)
		} else if channel, err = link.AcceptChannel(ctx, conn, noiseCarrier(kind), m.identity, &m.replay, m.authorize); err != nil {
			reason := failureReason(err)
			if reason == failTimeout {
				// Nothing that opened arrived, as from a scanner.
				reason = failUndecryptable
			}
			m.handshakeFailed(reason, "", "", kind)
			return
		}
		raw, err := channel.Receive(ctx)
		if err != nil {
			m.handshakeFailed(failTimeout, "", "", kind)
			channel.Close()
			return
		}
		h, err := wire.ParseHello(raw)
		if err != nil {
			m.handshakeFailed(failHello, "", "", kind)
			channel.Close()
			return
		}
		g, candidate, caps, refused := m.admitHello(conn, kind, channel, h)
		if refused != "" {
			m.handshakeFailed(refused, model.IDFromWire(h.Network), model.IDFromWire(h.Edge), kind)
			channel.Close()
			return
		}
		if candidate.Endpoint.Transport == model.TCP && candidate.Method == link.Punch {
			// Several Links to this peer may share a hole-punched connection.
			s, ok := conn.(*carrier.StreamLink)
			if !ok || !channel.Share() || !m.installPunch(s.Stream(), channel.Peer()) {
				channel.Close()
				return
			}
		}
		ack := wire.AppendHelloAck(nil, caps.bits())
		if err := channel.Send(ctx, ack); err != nil {
			channel.Close()
			return
		}
		caps.helloAck = ack
		g.register(channel, candidate, caps)
	}()
}

// admitHello finds the Edge and candidate a HELLO names, and the
// capabilities this side confirms, or why the HELLO is refused.
func (m *Manager) admitHello(conn carrier.Conn, kind model.Transport, channel *link.NoiseChannel, h wire.Hello) (*Edge, link.Candidate, linkCaps, string) {
	network := model.IDFromWire(h.Network)
	m.mu.Lock()
	var selected *Edge
	for k, g := range m.edges {
		cfg := g.policy.Load()
		if k.network == network && cfg.peer.Edge.ID.Wire() == h.Edge && bytes.Equal(cfg.peer.PublicKey, channel.Peer()) {
			selected = g
			break
		}
	}
	m.mu.Unlock()
	if selected == nil {
		return nil, link.Candidate{}, linkCaps{}, failHello
	}
	cfg := selected.policy.Load()
	if channel.Suite() != noiseSuite(cfg.cipher) {
		return nil, link.Candidate{}, linkCaps{}, failSuiteMismatch
	}
	if channel.KEX() != noiseKEX(cfg.keyExchange) {
		return nil, link.Candidate{}, linkCaps{}, failKEXMismatch
	}
	// The dialer must target an endpoint this Agent advertises and this
	// Edge's connection policy allows.
	for _, c := range selected.candidates(cfg, false) {
		if endpointFingerprint(c.Endpoint) != h.Endpoint {
			continue
		}
		if ws, ok := conn.(*carrier.WebSocket); ok && (kind != "" || !m.allowsEndpoint(c.Endpoint.Transport, ws.EndpointPath())) {
			continue
		}
		if len(h.Target) > 0 {
			address, ok := netip.AddrFromSlice(h.Target)
			if !ok {
				continue
			}
			var err error
			if c, err = link.ResolveCandidate(c, address); err != nil {
				continue
			}
		}
		var scope string
		if h.Scope != ([16]byte{}) {
			scope = hex.EncodeToString(h.Scope[:])
		}
		c, scoped := introducedScope(c, scope, cfg.peer.Endpoints)
		if !scoped || wireID(c.ID) != h.Candidate || kind != "" && c.Endpoint.Transport != kind || !candidateIngress(c, conn) {
			continue
		}
		offered := capsOf(h.Caps)
		t := c.Endpoint.Transport
		streams := offered.streams && m.streamsEnabled() && streamTransport(t)
		caps := linkCaps{
			pathExchange:  offered.pathExchange,
			streams:       streams,
			quicStreams:   offered.quicStreams && streams && t == model.QUIC,
			resume:        offered.resume && m.resumeEnabled(),
			windows:       offered.windows && streams && m.resumeEnabled(),
			linkState:     offered.linkState && m.linkStateEnabled(),
			sizeProbe:     offered.sizeProbe && streamTransport(t),
			accepted:      true,
			peerHeartbeat: time.Duration(h.HeartbeatMS) * time.Millisecond,
		}
		return selected, c, caps, ""
	}
	return nil, link.Candidate{}, linkCaps{}, failHello
}

func addressFamily(address net.Addr) int {
	host, _, err := net.SplitHostPort(address.String())
	if err != nil {
		return 0
	}
	ip, parseErr := netip.ParseAddr(host)
	if parseErr != nil {
		return 0
	}
	if ip.Unmap().Is4() {
		return 4
	}
	return 6
}

func candidateIngress(candidate link.Candidate, conn carrier.Conn) bool {
	// A scoped literal belongs to a receiving interface, not merely an address
	// family. Prevent a link arriving on a different NIC from claiming its ID.
	if candidate.NeedsScope() {
		remote, err := netip.ParseAddrPort(conn.RemoteAddr().String())
		if err != nil || !remote.Addr().IsLinkLocalUnicast() || remote.Addr().Zone() == "" {
			return false
		}
		zone := candidate.Address().Zone()
		if zone != "" && !sameLocalZone(zone, remote.Addr().Zone()) {
			return false
		}
	}

	if ws, ok := conn.(*carrier.WebSocket); ok {
		parsed, err := url.Parse(candidate.Endpoint.URL)
		if err != nil || candidate.Endpoint.Source != model.Manual {
			return false
		}
		return carrier.WebSocketPath(parsed) == ws.EndpointPath()
	}
	return candidate.Family == addressFamily(conn.RemoteAddr())
}

package edge

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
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
				if tc, ok := ic.Conn.(*tls.Conn); ok {
					state := tc.ConnectionState()
					ctx = context.WithValue(ctx, wsTLSStateKey{}, &state)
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
		first, err := reader.Peek(1)
		if err != nil {
			return
		}
		var current net.Conn = &bufferedConn{Conn: conn, reader: reader}
		switch first[0] {
		case 0x16: // TLS 1.3 handshake record for WSS (optionally with mTLS origin pull).
			secured := tls.Server(current, m.wssTLS)
			if err := secured.HandshakeContext(ctx); err != nil {
				return
			}
			current = secured
			fallthrough
		case 'G': // HTTP/1.1 WebSocket upgrade (direct WS/WSS or reverse-proxied).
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
		default:
			preface, err := reader.Peek(carrier.PunchPrefaceSize)
			if err != nil {
				return
			}
			if _, ok := carrier.MatchPunchPreface(m.identity, preface, m.allowedTCPPunchPeers()); ok {
				session, err := carrier.NewPunchMux(ctx, current, m.identity, m.tls, m.allowedTCPPunchPeers, true)
				if err != nil {
					return
				}
				if !stop() {
					session.Close()
					return
				}
				transferred = m.installPunch(session)
				if transferred {
					release()
				} else {
					session.Close()
				}
				return
			}
			conn.SetReadDeadline(time.Time{})
			if !stop() {
				return
			}
			transferred = true
			release()
			m.accept(carrier.NewStream(current), model.TCP)
		}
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
		var selected *Edge
		actualKind := kind
		channel, err := link.AcceptChannel(ctx, conn, noise.Carrier(kind), m.identity, &m.replay, func(hello noise.ClientHello) (noise.Config, error) {
			resolvedKind := kind
			if resolvedKind == "" {
				ws, ok := conn.(*carrier.WebSocket)
				if !ok || !m.allowsEndpoint(model.Transport(hello.Carrier), ws.EndpointPath()) {
					return noise.Config{}, errors.New("WebSocket endpoint policy denied")
				}
				resolvedKind = model.Transport(hello.Carrier)
			}
			m.mu.Lock()
			g := m.edges[key{model.IDFromWire(hello.Network), model.IDFromWire(hello.Initiator)}]
			m.mu.Unlock()
			if g == nil {
				return noise.Config{}, errors.New("unconfigured peer")
			}
			cfg := g.policy.Load()
			if cfg.self.Wire() != hello.Responder || cfg.peer.Edge.ID.Wire() != hello.Edge || !slices.Contains(cfg.peer.Edge.Transports, resolvedKind) {
				return noise.Config{}, errors.New("edge policy denied")
			}
			selected = g
			actualKind = resolvedKind
			return m.noiseConfig(cfg, resolvedKind), nil
		})
		if err != nil {
			return
		}
		introduction, err := receiveIntroduction(ctx, channel)
		if err != nil {
			channel.Close()
			return
		}
		cfg := selected.policy.Load()
		var candidate *link.Candidate
		// The remote dialing direction must target an endpoint actually advertised
		// by this Agent and allowed by this Edge's connection policy.
		for _, c := range selected.candidates(cfg, false) {
			if endpointFingerprint(c.Endpoint) != introduction.Endpoint {
				continue
			}
			if introduction.Target != "" {
				address, err := netip.ParseAddr(introduction.Target)
				if err != nil {
					continue
				}
				c, err = link.ResolveCandidate(c, address)
				if err != nil {
					continue
				}
			}
			var scoped bool
			c, scoped = introducedScope(c, introduction.Scope, cfg.peer.Endpoints)
			if !scoped {
				continue
			}
			if c.ID == introduction.Candidate && c.Endpoint.Transport == actualKind && candidateIngress(c, conn) {
				copy := c
				candidate = &copy
				break
			}
		}
		if candidate == nil {
			channel.Close()
			return
		}
		m.mu.Lock()
		stillCurrent := m.edges[key{cfg.network, cfg.peer.Node.ID}] == selected
		m.mu.Unlock()
		if !stillCurrent {
			channel.Close()
			return
		}
		// The acceptor confirms each offered capability in band.
		streams := introduction.TCPStreams && m.streamsEnabled() && streamTransport(actualKind)
		quicStreams := introduction.QUICStreams && streams && actualKind == model.QUIC
		resume := introduction.TCPResume && m.resumeEnabled()
		windows := introduction.Windows && streams && m.resumeEnabled()
		linkState := introduction.LinkState && m.linkStateEnabled()
		sizeProbe := introduction.SizeProbe && streamTransport(actualKind)
		selected.register(channel, *candidate, introduction.PathExchange, linkCaps{streams: streams, quicStreams: quicStreams, quicStreamHello: true, resume: resume, windows: windows, streamHello: true, linkState: linkState, linkStateHello: true, sizeProbe: sizeProbe, sizeProbeHello: true, accepted: true, peerHeartbeat: time.Duration(introduction.Heartbeat) * time.Millisecond})
	}()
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

	if candidate.Endpoint.Transport == model.TCP {
		_, punched := conn.(interface{ TCPPunch() bool })
		if (candidate.Method == link.Punch) != punched {
			return false
		}
	}
	if path, ok := conn.(interface{ EndpointPath() string }); ok {
		parsed, err := url.Parse(candidate.Endpoint.URL)
		if err != nil || candidate.Endpoint.Source != model.Manual {
			return false
		}
		return carrier.WebSocketPath(parsed) == path.EndpointPath()
	}
	return candidate.Family == addressFamily(conn.RemoteAddr())
}

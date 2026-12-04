package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noisev2"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	quic "github.com/eddiexyang/quic-go"
)

// Receive transfers a packet to the callback. The optional batch callback to
// New borrows its buffers only until it returns; retaining them requires a copy.
// Receive takes ownership of every buffer a peer's Links deliver.
type Receive func(context.Context, model.ID, []*packetbuf.Buffer) error
type key struct{ network, peer model.ID }
type policy struct {
	network     model.ID
	self        model.ID
	keyExchange model.KeyExchange
	cipher      model.CipherSuite
	peer        model.Peer
	endpoints   []model.Endpoint
	// failover is the Network's failover time; see linkTiming.
	failover time.Duration
}
type Manager struct {
	// muxResent counts stream frames sent again after a Link change;
	// stallResets, TCP session hops reset for a stall.
	muxResent          atomic.Uint64
	relayForwarded     atomic.Uint64 // bytes a relay forwarded in the buffers they arrived in
	relayCopied        atomic.Uint64 // bytes a relay copied instead
	stallResets        atomic.Uint64
	streamHandler      StreamHandler
	noResume           bool
	linkState          atomic.Pointer[LinkStateHandler]
	headers            link.Headers
	extensionMu        sync.Mutex
	extensionNext      time.Time
	extensionSlots     chan struct{}
	dns                *endpointDNS
	identity           ed25519.PrivateKey
	replay             noisev2.ReplayFilter
	ctx                context.Context
	cancel             context.CancelFunc
	listener           net.Listener
	tcp                *carrier.TCP
	punches            map[punchKey]*carrier.PunchMux
	punchDials         map[punchKey]*punchDial
	punchNotify        chan struct{}
	webListener        *connIngress
	webServer          *http.Server
	tls                *tls.Config
	wssTLS             *tls.Config
	requireOriginMTLS  bool
	wsRoots            *x509.CertPool
	sniffSlots         chan struct{}
	pending            map[net.Conn]bool
	udp                *carrier.UDP
	quic               *carrier.QUICHub
	receive            Receive
	mu                 sync.Mutex
	edges              map[key]*Edge
	slots              chan struct{}
	punchSlots         chan struct{}
	acceptSlots        chan struct{}
	wg                 sync.WaitGroup
	closed             bool
	linkOptions        link.Options
	streamWindow       uint64
	quicBudget         *quic.StreamReceiveBudget
	preferredTransport model.Transport
	consumingStreams   atomic.Int64
	stalledBytes       atomic.Int64
}

// Options configures transport and mux receive windows for a Manager.
type Options struct {
	QUIC         carrier.QUICOptions
	StreamWindow uint64
	// OriginClientCAs requires incoming WSS connections to authenticate with
	// a client certificate signed by one of these CAs (CDN mTLS origin pull).
	OriginClientCAs *x509.CertPool
	// OriginTLS optionally overrides the server TLS config for incoming WSS
	// connections (for example, a CA-signed origin certificate verified by a CDN).
	OriginTLS *tls.Config
	// WebSocketRoots overrides the CA roots trusted when dialing WSS endpoints
	// behind a CDN or reverse proxy (nil uses system roots plus peer identity pin).
	WebSocketRoots *x509.CertPool
	// PreferredTransport, when set and allowed by an Edge, causes the dialer to
	// use only this transport while healthy, falling back to other allowed
	// transports when all preferred candidates fail and switching back on recovery.
	PreferredTransport model.Transport
}

func New(parent context.Context, identity ed25519.PrivateKey, host string, port uint16, receive Receive, headers link.Headers, opts Options) (*Manager, error) {
	if len(identity) != ed25519.PrivateKeySize || receive == nil || headers == nil {
		return nil, errors.New("edge manager requires identity, packet receiver and headers")
	}
	tlsConfig, err := carrier.PeerServerTLS(identity)
	if err != nil {
		return nil, err
	}
	var quicBudget *quic.StreamReceiveBudget
	if opts.StreamWindow > 0 && opts.StreamWindow < uint64(muxWindow) {
		quicBudget = quic.NewStreamReceiveBudget(opts.StreamWindow)
		opts.QUIC.StreamReceiveBudget = quicBudget
	}
	listener, udp, quicHub, err := listenTransports(parent, identity, host, port, carrier.ListenTCP, opts.QUIC)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Manager{sniffSlots: make(chan struct{}, 64), pending: map[net.Conn]bool{}, identity: bytes.Clone(identity), ctx: ctx, cancel: cancel, listener: listener, udp: udp, receive: receive, headers: headers, edges: map[key]*Edge{}, slots: make(chan struct{}, 8), punchSlots: make(chan struct{}, 16), acceptSlots: make(chan struct{}, 64), punchNotify: make(chan struct{}), streamWindow: opts.StreamWindow, quicBudget: quicBudget, preferredTransport: opts.PreferredTransport}
	m.extensionSlots = make(chan struct{}, 4)
	m.dns = newEndpointDNS()
	m.tcp = listener
	m.quic = quicHub
	m.punches = map[punchKey]*carrier.PunchMux{}
	m.punchDials = map[punchKey]*punchDial{}
	m.tls = tlsConfig
	m.wsRoots = opts.WebSocketRoots
	if opts.OriginTLS != nil {
		m.wssTLS = opts.OriginTLS.Clone()
	} else {
		m.wssTLS = tlsConfig.Clone()
	}
	m.wssTLS.MinVersion = tls.VersionTLS13
	if len(m.wssTLS.CurvePreferences) == 0 {
		m.wssTLS.CurvePreferences = []tls.CurveID{tls.X25519}
	}
	m.wssTLS.NextProtos = []string{"http/1.1"}
	if opts.OriginClientCAs != nil {
		m.requireOriginMTLS = true
		m.wssTLS.ClientAuth = tls.RequireAndVerifyClientCert
		m.wssTLS.ClientCAs = opts.OriginClientCAs
	}
	m.startHTTP()
	m.wg.Add(3)
	go m.acceptTCP()
	go m.acceptUDP()
	go m.acceptQUIC()
	return m, nil
}
func (m *Manager) Port() uint16 { return uint16(m.listener.Addr().(*net.TCPAddr).Port) }

func (m *Manager) STUNBinding(ctx context.Context, kind model.Transport, server netip.AddrPort) (netip.AddrPort, error) {
	if kind == model.TCP {
		return m.tcp.STUNBinding(ctx, server)
	}
	if kind != model.UDP {
		return netip.AddrPort{}, errors.New("unsupported STUN transport")
	}
	return m.udp.STUNBinding(ctx, server)
}
func (m *Manager) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	edges := m.edges
	m.edges = map[key]*Edge{}
	punches := m.punches
	m.punches = map[punchKey]*carrier.PunchMux{}
	pending := make([]net.Conn, 0, len(m.pending))
	for conn := range m.pending {
		pending = append(pending, conn)
	}
	m.mu.Unlock()
	m.listener.Close()
	m.webListener.Close()
	m.webServer.Close()
	for _, conn := range pending {
		conn.Close()
	}
	m.udp.Close()
	for _, session := range punches {
		session.Close()
	}
	for _, g := range edges {
		g.close()
	}
	m.wg.Wait()
	m.dns.wg.Wait()
	return nil
}

// Apply cannot fail after validation and does not bind new operating-system
// resources. The owning runtime prepares listener/TUN changes before calling it.
func (m *Manager) Apply(snapshot model.Snapshot) error {
	if err := snapshot.Validate(snapshot.AgentID); err != nil {
		return err
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return net.ErrClosed
	}
	hosts := map[string]bool{}
	for _, endpoint := range snapshot.Endpoints {
		if endpoint.Transport == model.TCP {
			if host := endpointHostname(endpoint.URL); host != "" {
				hosts[host] = true
			}
		}
	}
	for _, network := range snapshot.Networks {
		for _, peer := range network.Peers {
			for _, endpoint := range peer.Endpoints {
				if host := endpointHostname(endpoint.URL); host != "" {
					hosts[host] = true
				}
			}
		}
	}
	m.dns.configure(hosts)
	old := m.edges
	next := make(map[key]*Edge)
	retired := []*Edge{}
	var retiredLinks []*link.Link
	for _, network := range snapshot.Networks {
		for _, p := range network.Peers {
			k := key{network.ID, p.Node.ID}
			cfg := &policy{network: network.ID, self: network.Self.ID, keyExchange: network.KeyExchange.Effective(), cipher: network.Cipher, peer: p, endpoints: snapshot.Endpoints, failover: model.FailoverDuration(network.FailoverTime)}
			if existing := old[k]; existing != nil && compatible(existing.policy.Load(), cfg) {
				retiredLinks = append(retiredLinks, existing.updatePolicy(cfg)...)
				next[k] = existing
			} else {
				next[k] = m.newEdge(cfg)
				if existing != nil {
					retired = append(retired, existing)
				}
			}
		}
	}
	for k, g := range old {
		if _, ok := next[k]; !ok {
			retired = append(retired, g)
		}
	}
	m.edges = next
	admittedPeers := map[[32]byte]bool{}
	for _, g := range next {
		if peerX, err := noisev2.Ed25519PublicToX25519(g.policy.Load().peer.PublicKey); err == nil {
			admittedPeers[peerX] = true
		}
	}
	m.replay.Prune(admittedPeers)
	stalePunches := []*carrier.PunchMux{}
	for k, session := range m.punches {
		if !m.allowsTCPPunchLocked(session.Identity()) {
			delete(m.punches, k)
			stalePunches = append(stalePunches, session)
		} else {
			session.EnsureStreamCapacity(m.punchStreamCapacityLocked(session.Identity()))
		}
	}
	m.mu.Unlock()
	for _, l := range retiredLinks {
		l.Close()
	}
	for _, session := range stalePunches {
		session.Close()
	}
	for _, g := range retired {
		g.close()
	}
	return nil
}
func compatible(a, b *policy) bool {
	return a.network == b.network && a.self == b.self && a.keyExchange == b.keyExchange && a.cipher == b.cipher && a.peer.Node.ID == b.peer.Node.ID && a.peer.Edge.ID == b.peer.Edge.ID && bytes.Equal(a.peer.PublicKey, b.peer.PublicKey)
}

func (m *Manager) Send(ctx context.Context, network, remote model.ID, frame []byte) error {
	m.mu.Lock()
	g := m.edges[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		return link.ErrUnavailable
	}
	return g.selector.Send(ctx, frame)
}

// SendOwnedBatch consumes frames on both successful enqueue and policy errors.
func (m *Manager) SendOwnedBatch(ctx context.Context, network, remote model.ID, frames []*packetbuf.Buffer) error {
	m.mu.Lock()
	g := m.edges[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		packetbuf.ReleaseAll(frames)
		return link.ErrUnavailable
	}
	return g.selector.SendOwnedBatch(ctx, frames)
}
func (m *Manager) Report() []model.LinkStatus {
	m.mu.Lock()
	edges := make([]*Edge, 0, len(m.edges))
	for _, g := range m.edges {
		edges = append(edges, g)
	}
	m.mu.Unlock()
	result := []model.LinkStatus{}
	for _, g := range edges {
		links := g.selector.Report()
		streams := uint32(g.mux.streamCount() + g.quicStreamCount())
		for i := range links {
			if links[i].Active {
				links[i].StreamSessions = streams
			}
		}
		result = append(result, links...)
	}
	slices.SortFunc(result, func(a, b model.LinkStatus) int {
		if a.LinkID < b.LinkID {
			return -1
		}
		if a.LinkID > b.LinkID {
			return 1
		}
		return 0
	})
	return result
}

// Counters reports data-plane event totals for the Agent's report.
func (m *Manager) Counters() map[string]uint64 {
	return map[string]uint64{"mux_resent_frames": m.muxResent.Load(), "session_stall_resets": m.stallResets.Load(), "relay_forwarded_bytes": m.relayForwarded.Load(), "relay_copied_bytes": m.relayCopied.Load()}
}

func (m *Manager) noiseConfig(cfg *policy, kind model.Transport) noisev2.Config {
	return noisev2.Config{Network: cfg.network.Wire(), Edge: cfg.peer.Edge.ID.Wire(), Local: cfg.self.Wire(), Peer: cfg.peer.Node.ID.Wire(), Carrier: noisev2.Carrier(kind), KEX: noisev2.KEX(cfg.keyExchange.Effective()), Suite: noisev2.Suite(cfg.cipher), Identity: m.identity, PeerIdentity: cfg.peer.PublicKey}
}

// Package mesh reconciles configured peer edges over independently live Links.
package mesh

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
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/peer"
	"github.com/eddiexyang/graphnet/internal/transport"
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
	// detection is the Network's Link health timeout.
	detection time.Duration
}
type Mesh struct {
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
	replay             noise.ReplayFilter
	ctx                context.Context
	cancel             context.CancelFunc
	listener           net.Listener
	tcp                *transport.TCP
	punches            map[punchKey]*transport.PunchMux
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
	udp                *transport.UDP
	quic               *transport.QUICHub
	receive            Receive
	mu                 sync.Mutex
	groups             map[key]*group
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

// Options configures transport and mux receive windows for a Mesh.
type Options struct {
	QUIC         transport.QUICOptions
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

func NewWithOptions(parent context.Context, identity ed25519.PrivateKey, host string, port uint16, receive Receive, headers link.Headers, opts Options) (*Mesh, error) {
	if len(identity) != ed25519.PrivateKeySize || receive == nil || headers == nil {
		return nil, errors.New("mesh requires identity, packet receiver and headers")
	}
	tlsConfig, err := transport.PeerServerTLS(identity)
	if err != nil {
		return nil, err
	}
	var quicBudget *quic.StreamReceiveBudget
	if opts.StreamWindow > 0 && opts.StreamWindow < uint64(muxWindow) {
		quicBudget = quic.NewStreamReceiveBudget(opts.StreamWindow)
		opts.QUIC.StreamReceiveBudget = quicBudget
	}
	listener, udp, quicHub, err := listenTransports(parent, identity, host, port, transport.ListenTCP, opts.QUIC)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(parent)
	m := &Mesh{sniffSlots: make(chan struct{}, 64), pending: map[net.Conn]bool{}, identity: bytes.Clone(identity), ctx: ctx, cancel: cancel, listener: listener, udp: udp, receive: receive, headers: headers, groups: map[key]*group{}, slots: make(chan struct{}, 8), punchSlots: make(chan struct{}, 16), acceptSlots: make(chan struct{}, 64), punchNotify: make(chan struct{}), streamWindow: opts.StreamWindow, quicBudget: quicBudget, preferredTransport: opts.PreferredTransport}
	m.extensionSlots = make(chan struct{}, 4)
	m.dns = newEndpointDNS()
	m.tcp = listener
	m.quic = quicHub
	m.punches = map[punchKey]*transport.PunchMux{}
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
func (m *Mesh) Port() uint16 { return uint16(m.listener.Addr().(*net.TCPAddr).Port) }

func (m *Mesh) STUNBinding(ctx context.Context, kind model.Transport, server netip.AddrPort) (netip.AddrPort, error) {
	if kind == model.TCP {
		return m.tcp.STUNBinding(ctx, server)
	}
	if kind != model.UDP {
		return netip.AddrPort{}, errors.New("unsupported STUN transport")
	}
	return m.udp.STUNBinding(ctx, server)
}
func (m *Mesh) Close() error {
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil
	}
	m.closed = true
	m.cancel()
	groups := m.groups
	m.groups = map[key]*group{}
	punches := m.punches
	m.punches = map[punchKey]*transport.PunchMux{}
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
	for _, g := range groups {
		g.close()
	}
	m.wg.Wait()
	m.dns.wg.Wait()
	return nil
}

// Apply cannot fail after validation and does not bind new operating-system
// resources. The owning runtime prepares listener/TUN changes before calling it.
func (m *Mesh) Apply(snapshot model.Snapshot) error {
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
	old := m.groups
	next := make(map[key]*group)
	retired := []*group{}
	var retiredLinks []*link.Link
	for _, network := range snapshot.Networks {
		for _, p := range network.Peers {
			k := key{network.ID, p.Node.ID}
			cfg := &policy{network: network.ID, self: network.Self.ID, keyExchange: network.KeyExchange.Effective(), cipher: network.Cipher, peer: p, endpoints: snapshot.Endpoints, detection: model.FailureDetectionTime(network.FailureDetection)}
			if existing := old[k]; existing != nil && compatible(existing.policy.Load(), cfg) {
				retiredLinks = append(retiredLinks, existing.updatePolicy(cfg)...)
				next[k] = existing
			} else {
				next[k] = m.newGroup(cfg)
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
	m.groups = next
	admittedPeers := map[[32]byte]bool{}
	for _, g := range next {
		if peerX, err := noise.Ed25519PublicToX25519(g.policy.Load().peer.PublicKey); err == nil {
			admittedPeers[peerX] = true
		}
	}
	m.replay.Prune(admittedPeers)
	stalePunches := []*transport.PunchMux{}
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

func (m *Mesh) Send(ctx context.Context, network, remote model.ID, frame []byte) error {
	m.mu.Lock()
	g := m.groups[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		return link.ErrUnavailable
	}
	return g.edge.Send(ctx, frame)
}

// SendOwnedBatch consumes frames on both successful enqueue and policy errors.
func (m *Mesh) SendOwnedBatch(ctx context.Context, network, remote model.ID, frames []*packetbuf.Buffer) error {
	m.mu.Lock()
	g := m.groups[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		packetbuf.ReleaseAll(frames)
		return link.ErrUnavailable
	}
	return g.edge.SendOwnedBatch(ctx, frames)
}
func (m *Mesh) Report() []model.LinkStatus {
	m.mu.Lock()
	groups := make([]*group, 0, len(m.groups))
	for _, g := range m.groups {
		groups = append(groups, g)
	}
	m.mu.Unlock()
	result := []model.LinkStatus{}
	for _, g := range groups {
		links := g.edge.Report()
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
func (m *Mesh) Counters() map[string]uint64 {
	return map[string]uint64{"mux_resent_frames": m.muxResent.Load(), "session_stall_resets": m.stallResets.Load(), "relay_forwarded_bytes": m.relayForwarded.Load(), "relay_copied_bytes": m.relayCopied.Load()}
}

func (m *Mesh) secure(cfg *policy, kind model.Transport) noise.Config {
	return noise.Config{Network: cfg.network.Wire(), Edge: cfg.peer.Edge.ID.Wire(), Local: cfg.self.Wire(), Peer: cfg.peer.Node.ID.Wire(), Carrier: noise.Carrier(kind), KEX: noise.KEX(cfg.keyExchange.Effective()), Suite: noise.Suite(cfg.cipher), Identity: m.identity, PeerIdentity: cfg.peer.PublicKey}
}
func (m *Mesh) acceptTCP() {
	defer m.wg.Done()
	for {
		conn, err := m.listener.Accept()
		if err != nil {
			return
		}
		m.classify(conn)
	}
}
func (m *Mesh) acceptUDP() {
	defer m.wg.Done()
	for {
		conn, err := m.udp.Accept(m.ctx)
		if err != nil {
			return
		}
		m.accept(conn, model.UDP)
	}
}
func (m *Mesh) acceptQUIC() {
	defer m.wg.Done()
	for {
		conn, err := m.quic.Accept(m.ctx)
		if err != nil {
			return
		}
		m.accept(conn, model.QUIC)
	}
}
func (m *Mesh) accept(conn transport.Conn, kind model.Transport) {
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
		var selected *group
		actualKind := kind
		channel, err := peer.Accept(ctx, conn, noise.Carrier(kind), m.identity, &m.replay, func(hello noise.ClientHello) (noise.Config, error) {
			resolvedKind := kind
			if resolvedKind == "" {
				ws, ok := conn.(*transport.WebSocket)
				if !ok || !m.allowsEndpoint(model.Transport(hello.Carrier), ws.EndpointPath()) {
					return noise.Config{}, errors.New("WebSocket endpoint policy denied")
				}
				resolvedKind = model.Transport(hello.Carrier)
			}
			m.mu.Lock()
			g := m.groups[key{model.IDFromWire(hello.Network), model.IDFromWire(hello.Initiator)}]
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
			return m.secure(cfg, resolvedKind), nil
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
		stillCurrent := m.groups[key{cfg.network, cfg.peer.Node.ID}] == selected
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

type group struct {
	mux               *mux
	qmu               sync.Mutex
	qlinks            map[*link.Link]map[uint64]*qhopStream
	qclosed           bool
	extensionInflight int
	extensionStart    time.Time
	mesh              *Mesh
	policy            atomic.Pointer[policy]
	edge              *link.Edge
	ctx               context.Context
	cancel            context.CancelFunc
	wake              chan struct{}
	mu                sync.Mutex
	links             map[string]*link.Link
	linkCandidates    map[string]link.Candidate
	linkCaps          map[string]linkCaps
	attempts          map[string]*attempt
	retained          map[string]link.Candidate
	suppressed        map[string]string
	retiring          map[string]*retirement
	draining          map[string]time.Time // disallowed Links kept until replaced
	keepers           map[link.Path]string
	wg                sync.WaitGroup
}
type attempt struct {
	last      time.Time
	candidate link.Candidate
	cancel    context.CancelFunc
	inflight  bool
	next      time.Time
	delay     time.Duration
}

func (m *Mesh) newGroup(cfg *policy) *group {
	ctx, cancel := context.WithCancel(m.ctx)
	g := &group{mesh: m, edge: link.NewCoordinatedEdge(cfg.self, cfg.peer.Node.ID, cfg.peer.Edge.PreferredCandidate), ctx: ctx, cancel: cancel, wake: make(chan struct{}, 1), links: map[string]*link.Link{}, linkCandidates: map[string]link.Candidate{}, linkCaps: map[string]linkCaps{}, attempts: map[string]*attempt{}, retained: map[string]link.Candidate{}}
	g.policy.Store(cfg)
	g.suppressed = map[string]string{}
	g.retiring = map[string]*retirement{}
	g.draining = map[string]time.Time{}
	g.keepers = map[link.Path]string{}
	// IDs differ in parity so both Agents can open streams without coordination.
	g.mux = newMux(g, cfg.self < cfg.peer.Node.ID, func(s *muxStream) { m.acceptMuxStream(g, s) })
	g.wg.Add(1)
	go g.schedule()
	return g
}
func (g *group) close() {
	g.closeQUICStreams()
	g.mux.close()
	g.cancel()
	g.mu.Lock()
	links := make([]*link.Link, 0, len(g.links))
	for _, l := range g.links {
		links = append(links, l)
	}
	g.mu.Unlock()
	for _, l := range links {
		l.Close()
	}
	g.wg.Wait()
}

// linkCaps lists capabilities this side offered (dialer) or accepted from an
// offer (acceptor, which announces each with a hello message).
type linkCaps struct {
	streams, streamHello, linkState, linkStateHello bool
	quicStreams, quicStreamHello                    bool
	resume, windows                                 bool
	sizeProbe, sizeProbeHello                       bool
	accepted                                        bool
	// peerHeartbeat is the dialer's heartbeat, as its introduction stated.
	peerHeartbeat time.Duration
	// heartbeat is the dialer's heartbeat as the acceptor understood its
	// introduction; the dialer never probes more slowly than that.
	heartbeat time.Duration
}

// legacyHeartbeat is the heartbeat of dialers that do not state theirs.
const legacyHeartbeat = 2 * time.Second

// linkTiming derives a Link's heartbeat and timeout from the Network's
// failover time: a silent Link fails within its timeout plus one heartbeat,
// two thirds of it, which leaves the last third to reroute and rebuild
// sessions. An acceptor also allows three of the dialer's heartbeats, so a
// dialer with a slower setting is not taken for failed. A TCP-backed Link
// stretches the timeout to its RTT; see Link.timeoutLocked.
func linkTiming(detection time.Duration, caps linkCaps) (heartbeat, timeout time.Duration) {
	timeout = detection / 2
	if caps.accepted {
		peer := caps.peerHeartbeat
		if peer <= 0 {
			peer = legacyHeartbeat
		}
		timeout = max(timeout, 3*min(peer, model.MaxFailureDetection*time.Millisecond/3))
	}
	heartbeat = timeout / 3
	if !caps.accepted && caps.heartbeat > 0 && caps.heartbeat < heartbeat {
		// The acceptor's timeout allows three of the heartbeats this side
		// stated when the Link was set up; probing more slowly than that
		// would have the acceptor take the Link for failed. The timeout still
		// spans at most 64 heartbeats.
		heartbeat = caps.heartbeat
		timeout = min(timeout, 64*heartbeat)
	}
	return heartbeat, timeout
}

func (g *group) register(channel *peer.Channel, candidate link.Candidate, pathExchange bool, caps linkCaps) {
	g.mu.Lock()
	if g.ctx.Err() != nil {
		g.mu.Unlock()
		channel.Close()
		return
	}
	cfg := g.policy.Load()
	if !g.allowsCandidateLocked(cfg, candidate) {
		g.mu.Unlock()
		channel.Close()
		return
	}
	options := g.mesh.linkOptions
	if options.Heartbeat == 0 {
		options.Heartbeat, options.Timeout = linkTiming(cfg.detection, caps)
	}
	options.PathExchange = pathExchange
	options.Accepted = caps.accepted
	if caps.streams {
		options.Streams, options.StreamHello = g.mux, caps.streamHello
	}
	if caps.quicStreams && channel.SupportsSubstreams() {
		options.QUICStreams = true
		options.QUICStreamHello = caps.quicStreamHello
		options.QUICStreamHandler = g
		options.Substreams = &link.SubstreamProvider{
			Open: func(ctx context.Context, urgency int8, incremental bool) (link.Substream, error) {
				return channel.OpenSubstream(ctx, urgency, incremental)
			},
			Accept: func(ctx context.Context) (link.Substream, error) {
				return channel.AcceptSubstream(ctx)
			},
			ErrorCode: peer.SubstreamErrorCode,
		}
	}
	if caps.linkState {
		options.LinkState, options.LinkStateHello = g, caps.linkStateHello
	}
	options.SizeProbe, options.SizeProbeHello = caps.sizeProbe, caps.sizeProbeHello
	options.Resume = caps.resume
	options.Windows = caps.windows
	if h := g.mesh.linkStateHandler(); h != nil {
		options.Failed = h.LinkFailed
	}
	l, err := link.New(g.ctx, channel, link.Info{NetworkID: cfg.network, EdgeID: cfg.peer.Edge.ID, PeerID: cfg.peer.Node.ID, CandidateID: candidate.ID, Transport: candidate.Endpoint.Transport}, g.mesh.headers, options)
	if err != nil {
		g.mu.Unlock()
		channel.Close()
		return
	}
	g.links[l.ID()] = l
	g.linkCandidates[l.ID()] = candidate
	g.linkCaps[l.ID()] = caps
	if candidate.Endpoint.Source == model.Observed || candidate.Target.IsValid() {
		g.retained[candidate.ID] = candidate
	}
	g.edge.Add(l)
	g.wg.Add(2)
	g.mu.Unlock()
	// A slow local TUN or downstream peer must not hold up path negotiation.
	go func() {
		defer g.wg.Done()
		for {
			select {
			case message := <-l.Selections():
				g.edge.HandleSelection(l, message)
				g.wakeSchedule()
			case message := <-l.Retirements():
				g.handleRetirement(l, message)
			case <-l.Done():
				return
			case <-g.ctx.Done():
				return
			}
		}
	}()
	go func() {
		defer g.wg.Done()
		defer func() {
			l.Close()
			g.edge.Remove(l.ID())
			g.mu.Lock()
			delete(g.links, l.ID())
			delete(g.linkCandidates, l.ID())
			g.mu.Unlock()
		}()

		var owners [packetbuf.BatchSize]*packetbuf.Buffer
		for {
			count, err := l.ReadOwnedBatch(g.ctx, owners[:])
			if err != nil {
				return
			}
			// The receiver forwards transit frames in these buffers.
			g.mesh.receive(g.ctx, cfg.peer.Node.ID, owners[:count])
			clear(owners[:count])
		}
	}()
}

func candidateIngress(candidate link.Candidate, conn transport.Conn) bool {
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
		return transport.WebSocketPath(parsed) == path.EndpointPath()
	}
	return candidate.Family == addressFamily(conn.RemoteAddr())
}

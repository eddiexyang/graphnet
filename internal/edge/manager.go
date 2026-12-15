package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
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
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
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
	mtu      int
}
type Manager struct {
	// muxResent counts stream frames sent again after a Link change.
	muxResent         atomic.Uint64
	relayForwarded    atomic.Uint64 // bytes a relay forwarded in the buffers they arrived in
	relayCopied       atomic.Uint64 // bytes a relay copied instead
	streamHandler     atomic.Pointer[StreamHandler]
	linkState         atomic.Pointer[LinkStateHandler]
	headers           link.Headers
	extensionMu       sync.Mutex
	extensionNext     time.Time
	extensionSlots    chan struct{}
	dns               *endpointDNS
	identity          ed25519.PrivateKey
	replay            noise.ReplayFilter
	ctx               context.Context
	cancel            context.CancelFunc
	listener          net.Listener
	tcp               *carrier.TCP
	punches           map[punchKey]*punched
	punchDials        map[punchKey]*punchDial
	punchNotify       chan struct{}
	webListener       *connIngress
	webServer         *http.Server
	sniffSlots        chan struct{}
	pending           map[net.Conn]bool
	udp               *carrier.UDP
	receive           Receive
	mu                sync.Mutex
	edges             map[key]*Edge
	draining          map[*Edge]struct{}
	drainingByKey     map[key][]*Edge
	drainingPunches   map[*carrier.Stream]struct{}
	slots             chan struct{}
	punchSlots        chan struct{}
	acceptSlots       chan struct{}
	wg                sync.WaitGroup
	closed            bool
	linkOptions       link.Options
	streamWindow      uint64
	record            func(model.AgentEvent)
	onDrainStart      func(network, peer model.ID)
	onDrainDone       func(network, peer model.ID)
	handshakeFailures handshakeFailures
	consumingStreams  atomic.Int64
	stalledBytes      atomic.Int64
}

// Options configures transport and mux receive windows for a Manager.
type Options struct {
	StreamWindow uint64
	// Record takes the Agent's events: Link transitions, MTU errors and
	// handshake failures. It must not block.
	Record func(model.AgentEvent)
	// OnDrainStart and OnDrainDone bracket the graceful drain of a disabled
	// Edge whose peer remains admitted in the network directory.
	OnDrainStart func(network, peer model.ID)
	OnDrainDone  func(network, peer model.ID)
}

func New(parent context.Context, identity ed25519.PrivateKey, host string, port uint16, receive Receive, headers link.Headers, opts Options) (*Manager, error) {
	if len(identity) != ed25519.PrivateKeySize || receive == nil || headers == nil {
		return nil, errors.New("edge manager requires identity, packet receiver and headers")
	}
	m := &Manager{sniffSlots: make(chan struct{}, 64), pending: map[net.Conn]bool{}, identity: bytes.Clone(identity), receive: receive, headers: headers, edges: map[key]*Edge{}, draining: map[*Edge]struct{}{}, drainingByKey: map[key][]*Edge{}, drainingPunches: map[*carrier.Stream]struct{}{}, slots: make(chan struct{}, 8), punchSlots: make(chan struct{}, 16), acceptSlots: make(chan struct{}, 64), punchNotify: make(chan struct{}), streamWindow: opts.StreamWindow, record: opts.Record, onDrainStart: opts.OnDrainStart, onDrainDone: opts.OnDrainDone}
	listener, udp, err := listenTransports(parent, host, port, carrier.ListenTCP)
	if err != nil {
		return nil, err
	}
	m.ctx, m.cancel = context.WithCancel(parent)
	m.listener, m.udp = listener, udp
	m.extensionSlots = make(chan struct{}, 4)
	m.dns = newEndpointDNS()
	m.tcp = listener
	m.punches = map[punchKey]*punched{}
	m.punchDials = map[punchKey]*punchDial{}
	m.startHTTP()
	m.wg.Add(2)
	go m.acceptTCP()
	go m.acceptUDP()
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
	m.punches = map[punchKey]*punched{}
	drainingPunches := make([]*carrier.Stream, 0, len(m.drainingPunches))
	for s := range m.drainingPunches {
		drainingPunches = append(drainingPunches, s)
	}
	m.drainingPunches = map[*carrier.Stream]struct{}{}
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
	for _, entry := range punches {
		entry.stream.Close()
	}
	for _, s := range drainingPunches {
		s.Close()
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
	type drainItem struct {
		key  key
		edge *Edge
	}
	var toDrain []drainItem
	var retiredLinks []*link.Link
	directoryKeys := map[key][]byte{}
	for _, network := range snapshot.Networks {
		for _, dest := range network.Directory {
			directoryKeys[key{network.ID, dest.NodeID}] = dest.PublicKey
		}
		for _, p := range network.Peers {
			k := key{network.ID, p.Node.ID}
			cfg := &policy{network: network.ID, self: network.Self.ID, keyExchange: network.KeyExchange.Effective(), cipher: network.Cipher, peer: p, endpoints: snapshot.Endpoints, failover: model.FailoverDuration(network.FailoverTime), mtu: network.MTU}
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
			if pub, admitted := directoryKeys[k]; admitted && bytes.Equal(pub, g.policy.Load().peer.PublicKey) && g.hasEstablishedLink() {
				m.draining[g] = struct{}{}
				m.drainingByKey[k] = append(m.drainingByKey[k], g)
				toDrain = append(toDrain, drainItem{key: k, edge: g})
				m.wg.Add(1)
				continue
			}
			retired = append(retired, g)
		}
	}
	m.edges = next
	admittedPeers := map[[32]byte]bool{}
	for _, g := range next {
		if peerX, err := noise.Ed25519PublicToX25519(g.policy.Load().peer.PublicKey); err == nil {
			admittedPeers[peerX] = true
		}
	}
	m.replay.Prune(admittedPeers)
	stalePunches := []*punched{}
	for k, entry := range m.punches {
		if !m.allowsTCPPunchLocked(entry.identity) {
			delete(m.punches, k)
			if len(m.draining) > 0 && entry.stream.Links() > 0 {
				m.drainingPunches[entry.stream] = struct{}{}
				continue
			}
			stalePunches = append(stalePunches, entry)
		}
	}
	onDrainStart, onDrainDone := m.onDrainStart, m.onDrainDone
	m.mu.Unlock()
	for _, item := range toDrain {
		if onDrainStart != nil {
			onDrainStart(item.key.network, item.key.peer)
		}
		go func(item drainItem) {
			defer m.wg.Done()
			item.edge.drainAndClose()
			var closeStreams []*carrier.Stream
			m.mu.Lock()
			delete(m.draining, item.edge)
			list := m.drainingByKey[item.key]
			for i, existing := range list {
				if existing == item.edge {
					list = append(list[:i], list[i+1:]...)
					break
				}
			}
			if len(list) == 0 {
				delete(m.drainingByKey, item.key)
			} else {
				m.drainingByKey[item.key] = list
			}
			for s := range m.drainingPunches {
				if s.Links() == 0 || len(m.draining) == 0 {
					delete(m.drainingPunches, s)
					closeStreams = append(closeStreams, s)
				}
			}
			m.mu.Unlock()
			for _, s := range closeStreams {
				s.Close()
			}
			if onDrainDone != nil {
				onDrainDone(item.key.network, item.key.peer)
			}
		}(item)
	}
	for _, l := range retiredLinks {
		l.Close()
	}
	for _, entry := range stalePunches {
		entry.stream.Close()
	}
	for _, g := range retired {
		g.close()
	}
	return nil
}
func compatible(a, b *policy) bool {
	return a.network == b.network && a.mtu == b.mtu && a.self == b.self && a.keyExchange == b.keyExchange && a.cipher == b.cipher && a.peer.Node.ID == b.peer.Node.ID && a.peer.Edge.ID == b.peer.Edge.ID && bytes.Equal(a.peer.PublicKey, b.peer.PublicKey)
}

func (m *Manager) sendEdgeLocked(k key) *Edge {
	if g := m.edges[k]; g != nil {
		return g
	}
	if list := m.drainingByKey[k]; len(list) > 0 {
		return list[len(list)-1]
	}
	return nil
}

func (m *Manager) Send(ctx context.Context, network, remote model.ID, frame []byte) error {
	m.mu.Lock()
	g := m.sendEdgeLocked(key{network, remote})
	m.mu.Unlock()
	if g == nil {
		return link.ErrUnavailable
	}
	return g.selector.Send(ctx, frame)
}

// SendOwnedBatch consumes frames on both successful enqueue and policy errors.
func (m *Manager) SendOwnedBatch(ctx context.Context, network, remote model.ID, frames []*packetbuf.Buffer) error {
	m.mu.Lock()
	g := m.sendEdgeLocked(key{network, remote})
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
	now := time.Now()
	for _, g := range edges {
		links := g.report(now)
		streams := uint32(g.mux.streamCount())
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
	counters := map[string]uint64{"mux_resent_frames": m.muxResent.Load(), "relay_forwarded_bytes": m.relayForwarded.Load(), "relay_copied_bytes": m.relayCopied.Load()}
	m.handshakeFailures.add(counters)
	return counters
}

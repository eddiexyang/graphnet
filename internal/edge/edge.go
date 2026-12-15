package edge

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

type Edge struct {
	mux               *mux
	extensionInflight int
	extensionStart    time.Time
	manager           *Manager
	policy            atomic.Pointer[policy]
	selector          *link.Selector
	ctx               context.Context
	cancel            context.CancelFunc
	schedCtx          context.Context
	schedCancel       context.CancelFunc
	wake              chan struct{}
	mu                sync.Mutex
	drainingEdge      bool
	links             map[string]*link.Link
	linkCandidates    map[string]link.Candidate
	linkSetups        map[string]linkSetup
	attempts          map[string]*attempt
	retained          map[string]link.Candidate
	suppressed        map[string]string
	retiring          map[string]*retirement
	draining          map[string]time.Time // disallowed Links kept until replaced
	keepers           map[link.Path]string
	wg                sync.WaitGroup
	// observed holds when each reported Link entered its state and when
	// each candidate went up or down; observedMu guards it.
	observedMu sync.Mutex
	observed   observed
}
type attempt struct {
	// handshaking is set once the carrier connected.
	handshaking atomic.Bool
	last        time.Time
	candidate   link.Candidate
	cancel      context.CancelFunc
	inflight    bool
	next        time.Time
	delay       time.Duration
}

func (m *Manager) newEdge(cfg *policy) *Edge {
	ctx, cancel := context.WithCancel(m.ctx)
	schedCtx, schedCancel := context.WithCancel(ctx)
	g := &Edge{manager: m, selector: link.NewSelector(cfg.self, cfg.peer.Node.ID, cfg.peer.Edge.PreferredCandidate), ctx: ctx, cancel: cancel, schedCtx: schedCtx, schedCancel: schedCancel, wake: make(chan struct{}, 1), links: map[string]*link.Link{}, linkCandidates: map[string]link.Candidate{}, linkSetups: map[string]linkSetup{}, attempts: map[string]*attempt{}, retained: map[string]link.Candidate{}}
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
func (g *Edge) close() {
	g.schedCancel()
	g.mux.close()
	g.cancel()
	g.mu.Lock()
	g.drainingEdge = true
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

func (g *Edge) hasEstablishedLink() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, l := range g.links {
		if l.Established() {
			return true
		}
	}
	return false
}

// drainAndClose stops new dials and mux streams, lets established Links flush
// queued data frames and finish reading in-flight peer frames, and waits for
// all reader goroutines to deliver buffered packets before cancelling g.ctx.
func (g *Edge) drainAndClose() {
	g.schedCancel()
	g.mux.close()
	g.mu.Lock()
	g.drainingEdge = true
	links := make([]*link.Link, 0, len(g.links))
	for _, l := range g.links {
		links = append(links, l)
	}
	g.mu.Unlock()
	var drainWG sync.WaitGroup
	for _, l := range links {
		if !l.Established() {
			l.Close()
			continue
		}
		drainWG.Add(1)
		go func(l *link.Link) {
			defer drainWG.Done()
			l.Drain(l.DrainTimeout())
		}(l)
	}
	drainWG.Wait()
	g.wg.Wait()
	g.cancel()
}

// linkSetup is what the HELLO exchange settled for a Link.
type linkSetup struct {
	accepted bool
	// peerHeartbeat is the dialer's heartbeat, as its HELLO stated.
	peerHeartbeat time.Duration
	// heartbeat is the heartbeat the dialer stated; it never probes more
	// slowly than that.
	heartbeat time.Duration
	// helloAck is the acceptor's HELLO_ACK, sent again for a repeated HELLO.
	helloAck []byte
}

// linkTiming derives a Link's heartbeat and timeout from the Network's
// failover time: a silent Link fails within its timeout plus one heartbeat,
// two thirds of it, which leaves the last third to reroute and rebuild
// sessions. An acceptor also allows three of the dialer's heartbeats, so a
// dialer with a slower setting is not taken for failed. A TCP-backed Link
// stretches the timeout to its RTT; see Link.timeoutLocked.
func linkTiming(failover time.Duration, setup linkSetup) (heartbeat, timeout time.Duration) {
	timeout = failover / 2
	if setup.accepted && setup.peerHeartbeat > 0 {
		timeout = max(timeout, 3*min(setup.peerHeartbeat, model.MaxFailoverTime*time.Millisecond/3))
	}
	heartbeat = timeout / 3
	if !setup.accepted && setup.heartbeat > 0 && setup.heartbeat < heartbeat {
		// The acceptor's timeout allows three of the heartbeats this side
		// stated when the Link was set up; probing more slowly than that
		// would have the acceptor take the Link for failed. The timeout still
		// spans at most 64 heartbeats.
		heartbeat = setup.heartbeat
		timeout = min(timeout, 64*heartbeat)
	}
	return heartbeat, timeout
}

func (g *Edge) register(channel *link.NoiseChannel, candidate link.Candidate, setup linkSetup) {
	g.mu.Lock()
	if g.ctx.Err() != nil || g.drainingEdge {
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
	options := g.manager.linkOptions
	if options.Heartbeat == 0 {
		options.Heartbeat, options.Timeout = linkTiming(cfg.failover, setup)
	}
	options.Accepted = setup.accepted
	options.HelloAck = setup.helloAck
	t := candidate.Endpoint.Transport
	streams := g.manager.streamsEnabled() && streamTransport(t)
	if streams {
		options.Streams = g.mux
	}
	if g.manager.linkStateHandler() != nil {
		options.LinkState = g
	}
	options.SizeProbe = streamTransport(t)
	if h := g.manager.linkStateHandler(); h != nil {
		options.Failed = h.LinkFailed
	}
	options.Record = func(e model.AgentEvent) {
		if e.Kind == model.EventLinkUp || e.Kind == model.EventLinkDown {
			g.flapped(candidate.ID, time.Now())
		}
		g.manager.recordEvent(e)
	}
	l, err := link.New(g.ctx, channel, link.Info{NetworkID: cfg.network, EdgeID: cfg.peer.Edge.ID, PeerID: cfg.peer.Node.ID, CandidateID: candidate.ID, Transport: candidate.Endpoint.Transport}, g.manager.headers, options)
	if err != nil {
		g.mu.Unlock()
		channel.Close()
		return
	}
	g.links[l.ID()] = l
	g.linkCandidates[l.ID()] = candidate
	g.linkSetups[l.ID()] = setup
	if candidate.Endpoint.Source == model.Observed || candidate.Target.IsValid() {
		g.retained[candidate.ID] = candidate
	}
	g.selector.Add(l)
	g.wg.Add(2)
	g.mu.Unlock()
	// A slow local TUN or downstream peer must not hold up path negotiation.
	go func() {
		defer g.wg.Done()
		for {
			select {
			case message := <-l.Selections():
				g.selector.HandleSelection(l, message)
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
			g.selector.Remove(l.ID())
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
			g.manager.receive(g.ctx, cfg.peer.Node.ID, owners[:count])
			clear(owners[:count])
		}
	}()
}

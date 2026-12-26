package agent

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/model"
)

const (
	// loopQuiet is how long a network drops no looping packet before the
	// next one records an event again.
	loopQuiet = 30 * time.Second
	// loopRefresh bounds how long a Link's changed peer address takes to
	// reach the underlay addresses.
	loopRefresh = 2 * time.Second
	// recentControllers and recentSTUN bound the addresses kept of each.
	recentControllers = 8
	recentSTUN        = 32
)

// loopEvents are the event texts of each forwarding.LoopReason.
var loopEvents = [...]string{
	forwarding.LoopOwnExit: "the host routed into this network's interface packets that this Agent is the exit for, so they would come back to it: they are dropped. " +
		"The host must not route the prefixes this Agent advertises into its own interface",
	forwarding.LoopAgentTraffic: "the host routed the Agent's own traffic, to a Link peer, a controller or a STUN server, into this network's interface: it is dropped. " +
		"Mark the Agent's sockets with --fwmark, or bind them with --bind-interface, and keep them out of the routing rule",
}

// loopGuard drops the packets read from the GraphNet interfaces that the
// host routed there by mistake and that would loop. It counts them by
// network and reason, and records an event when a network starts to loop.
type loopGuard struct {
	underlay atomic.Pointer[map[netip.Addr]struct{}]
	counts   sync.Map // loopKey → *loopCount
	record   func(model.AgentEvent)
	wake     chan struct{}

	mu          sync.Mutex
	links       []netip.Addr
	controllers []netip.Addr
	stun        []netip.Addr
}

type loopKey struct {
	network model.ID
	reason  forwarding.LoopReason
}

type loopCount struct {
	packets atomic.Uint64
	// last is the Unix time in nanoseconds of the last drop, 0 for none.
	last atomic.Int64
}

func newLoopGuard(record func(model.AgentEvent)) *loopGuard {
	g := &loopGuard{record: record, wake: make(chan struct{}, 1)}
	g.underlay.Store(&map[netip.Addr]struct{}{})
	return g
}

// Underlay reports whether the Agent itself sends to ip underneath.
func (g *loopGuard) Underlay(ip netip.Addr) bool {
	set := *g.underlay.Load()
	if len(set) == 0 {
		return false
	}
	_, ok := set[ip.Unmap()]
	return ok
}

// Dropped counts a looping packet, and records an event when it is the
// first after a quiet period.
func (g *loopGuard) Dropped(network model.ID, reason forwarding.LoopReason) {
	value, ok := g.counts.Load(loopKey{network, reason})
	if !ok {
		value, _ = g.counts.LoadOrStore(loopKey{network, reason}, &loopCount{})
	}
	count := value.(*loopCount)
	count.packets.Add(1)
	now := time.Now().UnixNano()
	if previous := count.last.Swap(now); previous == 0 || now-previous > int64(loopQuiet) {
		g.record(model.AgentEvent{At: time.Now().UTC(), Kind: model.EventRoutingLoop, NetworkID: network, Reason: loopEvents[reason]})
	}
}

// counters adds the counts of every network that dropped a looping packet,
// and zeros for the others of networks.
func (g *loopGuard) counters(counters map[string]uint64, networks []model.NetworkConfig) {
	for _, n := range networks {
		for _, reason := range forwarding.LoopReasons {
			counters[loopCounter(n.ID, reason)] = 0
		}
	}
	g.counts.Range(func(key, value any) bool {
		k := key.(loopKey)
		counters[loopCounter(k.network, k.reason)] = value.(*loopCount).packets.Load()
		return true
	})
}

func loopCounter(network model.ID, reason forwarding.LoopReason) string {
	return model.LoopCounter(network, reason.String())
}

// controller learns an address a controller connection was dialed to.
func (g *loopGuard) controller(ip netip.Addr) {
	g.mu.Lock()
	g.controllers = recent(g.controllers, ip.Unmap(), recentControllers)
	g.mu.Unlock()
	g.refreshSoon()
}

// stunServer learns the address of a STUN server the Agent probes.
func (g *loopGuard) stunServer(ip netip.Addr) {
	g.mu.Lock()
	changed := !slices.Contains(g.stun, ip.Unmap())
	g.stun = recent(g.stun, ip.Unmap(), recentSTUN)
	g.mu.Unlock()
	if changed {
		g.refreshSoon()
	}
}

// recent moves ip to the end of list, which keeps at most limit addresses.
func recent(list []netip.Addr, ip netip.Addr, limit int) []netip.Addr {
	list = slices.DeleteFunc(list, func(a netip.Addr) bool { return a == ip })
	list = append(list, ip)
	if len(list) > limit {
		list = slices.Delete(list, 0, len(list)-limit)
	}
	return list
}

func (g *loopGuard) refreshSoon() {
	select {
	case g.wake <- struct{}{}:
	default:
	}
}

// run keeps the underlay addresses current until ctx ends: the Links'
// peers, reported by links, and the controllers and STUN servers learned.
func (g *loopGuard) run(ctx context.Context, links func() []model.LinkStatus) {
	ticker := time.NewTicker(loopRefresh)
	defer ticker.Stop()
	for {
		var peers []netip.Addr
		for _, link := range links() {
			if remote, err := netip.ParseAddrPort(link.Remote); err == nil {
				peers = append(peers, remote.Addr().Unmap())
			}
		}
		slices.SortFunc(peers, func(a, b netip.Addr) int { return a.Compare(b) })
		peers = slices.Compact(peers)
		g.mu.Lock()
		g.links = peers
		set := make(map[netip.Addr]struct{}, len(peers)+len(g.controllers)+len(g.stun))
		for _, list := range [][]netip.Addr{g.links, g.controllers, g.stun} {
			for _, ip := range list {
				set[ip] = struct{}{}
			}
		}
		g.mu.Unlock()
		g.underlay.Store(&set)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-g.wake:
		}
	}
}

// underlayAddresses lists the underlay addresses, for tests and logs.
func (g *loopGuard) underlayAddresses() []netip.Addr {
	set := *g.underlay.Load()
	list := make([]netip.Addr, 0, len(set))
	for ip := range set {
		list = append(list, ip)
	}
	slices.SortFunc(list, func(a, b netip.Addr) int { return cmp.Compare(a.String(), b.String()) })
	return list
}

// ControllerAddress learns an address a connection to the controller was
// dialed to: a packet to it read from a GraphNet interface is the Agent's
// own traffic routed there, and is dropped.
func (r *DataPlane) ControllerAddress(ip netip.Addr) {
	if r.loop != nil {
		r.loop.controller(ip)
	}
}

// RebuildUnderlay replaces the Agent's sockets to its peers, after the
// interface they are bound to changed: a new UDP socket and listener, and
// every Link dials again.
func (r *DataPlane) RebuildUnderlay(ctx context.Context) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	state := r.state.Load()
	if state == nil || r.closed {
		return nil
	}
	r.rebuildEdges = true
	if err := r.applyLocked(ctx, state.snapshot.Clone()); err != nil {
		r.options.Logger.Error("rebuilding the sockets to peers on the new interface failed", "error", err)
		return fmt.Errorf("rebuild the sockets to peers: %w", err)
	}
	r.options.Logger.Info("sockets to peers rebuilt on the new interface")
	return nil
}

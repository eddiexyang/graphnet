package agent

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/sockets"
)

// loopQuiet is how long a network drops no looping packet before the next
// one records an event again.
const loopQuiet = 30 * time.Second

// loopEvents are the event texts of each forwarding.LoopReason.
var loopEvents = [...]string{
	forwarding.LoopOwnExit: "the host routed into this network's interface packets that this Agent is the exit for, so they would come back to it: they are dropped. " +
		"The host must not route the prefixes this Agent advertises into its own interface",
	forwarding.LoopAgentTraffic: "the host routed the Agent's own traffic into this network's interface: it is dropped. " +
		"The host's routing must keep the sockets marked with --fwmark, or bound with --bind-interface, out of the interface",
}

// loopGuard drops the packets read from the GraphNet interfaces that the
// host routed there by mistake and that would loop. There is one only while
// the Agent's sockets are kept out of the interfaces, by --fwmark or
// --bind-interface, and so only while such a packet is a mistake. It counts
// them by network and reason, and records an event when a network starts to
// loop.
type loopGuard struct {
	// sockets holds the Agent's own sockets underneath.
	sockets *sockets.Registry
	counts  sync.Map // loopKey → *loopCount
	record  func(model.AgentEvent)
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

func newLoopGuard(owned *sockets.Registry, record func(model.AgentEvent)) *loopGuard {
	return &loopGuard{sockets: owned, record: record}
}

// Agent reports whether one of the Agent's own sockets sends packets of
// protocol from local port to remote.
func (g *loopGuard) Agent(protocol uint8, local uint16, remote netip.AddrPort) bool {
	return g.sockets.Has(sockets.Tuple{Protocol: protocol, Local: local, Remote: remote})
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

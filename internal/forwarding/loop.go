package forwarding

import (
	"errors"
	"net/netip"

	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/model"
)

// ErrHostLoop refuses a packet read from a GraphNet interface that the host's
// routing put there by mistake, and that would come back to it.
var ErrHostLoop = errors.New("the host routed into the GraphNet interface a packet that would loop")

// LoopReason says why a packet read from a GraphNet interface was dropped as
// a loop.
type LoopReason uint8

const (
	// LoopOwnExit: this Agent is the exit of the packet's destination, so it
	// would write the packet back into the interface the host routed it into.
	LoopOwnExit LoopReason = iota
	// LoopAgentTraffic: the packet is one of the Agent's own sockets
	// underneath, a Link's, the controller connection's, a STUN probe's or an
	// exit's: same protocol, source port and destination. The host routed the
	// Agent's own traffic into the interface.
	LoopAgentTraffic
)

// LoopReasons are every LoopReason, in order.
var LoopReasons = [...]LoopReason{LoopOwnExit, LoopAgentTraffic}

// String is the reason's metric label.
func (r LoopReason) String() string {
	switch r {
	case LoopOwnExit:
		return model.LoopOwnExit
	case LoopAgentTraffic:
		return model.LoopAgentTraffic
	}
	return "unknown"
}

// LoopGuard drops the packets read from a GraphNet interface that would
// loop. Whoever reads the interface gives each Router the same one; there is
// one only while the Agent's sockets are kept out of the interface, by a mark
// or a bound interface.
type LoopGuard interface {
	// Agent reports whether one of the Agent's own sockets sends packets of
	// protocol from local port to remote underneath.
	Agent(protocol uint8, local uint16, remote netip.AddrPort) bool
	// Dropped counts one packet of network dropped for reason.
	Dropped(network model.ID, reason LoopReason)
}

type loopGuard struct{ LoopGuard }

// SetLoopGuard checks every packet from the interface with guard: one of the
// Agent's own sockets, or one this Agent is the exit of, is dropped rather
// than forwarded or delivered.
func (r *Router) SetLoopGuard(guard LoopGuard) {
	if guard == nil {
		r.loopGuard.Store(nil)
		return
	}
	r.loopGuard.Store(&loopGuard{guard})
}

// agentTraffic drops a packet of one of the Agent's own sockets; without a
// guard no packet is checked.
func (r *Router) agentTraffic(n *network, raw []byte, destination netip.Addr) error {
	guard := r.loopGuard.Load()
	if guard == nil {
		return nil
	}
	protocol, source, port, ok := ippkt.Ports(raw)
	if ok && guard.Agent(protocol, source, netip.AddrPortFrom(destination, port)) {
		guard.Dropped(n.id, LoopAgentTraffic)
		return ErrHostLoop
	}
	return nil
}

// ownExit drops a packet whose exit is this Agent; without a guard the
// packet is delivered.
func (r *Router) ownExit(n *network) bool {
	if guard := r.loopGuard.Load(); guard != nil {
		guard.Dropped(n.id, LoopOwnExit)
		return true
	}
	return false
}

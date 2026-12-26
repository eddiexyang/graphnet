package forwarding_test

import (
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

type loopRecorder struct {
	underlay map[netip.Addr]bool
	dropped  map[forwarding.LoopReason]int
	network  model.ID
}

func (l *loopRecorder) Underlay(ip netip.Addr) bool { return l.underlay[ip] }
func (l *loopRecorder) Dropped(network model.ID, reason forwarding.LoopReason) {
	l.network = network
	l.dropped[reason]++
}

func tcpv4(src, dst string) []byte {
	b := ipv4(src, dst)
	b[9] = 6
	b = append(b, make([]byte, 12)...)
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

// A packet the host routed into the interface that this Agent is the exit
// for, or that goes to an address the Agent sends to underneath, is dropped
// and counted by its reason; without a guard, the first is delivered as
// before.
func TestLoopGuardDropsHostRoutedLoops(t *testing.T) {
	state := testutil.Topology()
	n := &state.Networks[0]
	n.TCPProxy = true
	for i := range n.Edges {
		n.Edges[i].Transports = []model.Transport{model.TCP}
	}
	n.Nodes[0].AdvertisedSubnets = []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("0.0.0.0/0"), GatewayMode: model.GatewaySNAT}}
	n.Nodes[2].AdvertisedSubnets = []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), GatewayMode: model.GatewayOff}}
	compile := func(i int) model.Snapshot {
		snapshot, err := routing.Compile(state, n.Nodes[i].AgentID)
		if err != nil {
			t.Fatal(err)
		}
		return snapshot
	}
	var sent, delivered int
	router := func(snapshot model.Snapshot) *forwarding.Router {
		r, err := forwarding.New(snapshot, func(context.Context, model.ID, model.ID, []byte) error { sent++; return nil },
			func(context.Context, model.ID, []byte) error { delivered++; return nil })
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	ctx := context.Background()
	c := router(compile(2))
	self := n.Nodes[2].Address.String()

	// No guard: the packet to c's own subnet is delivered back.
	if err := c.FromTunnel(ctx, n.ID, ipv4(self, "192.168.10.7")); err != nil || delivered != 1 {
		t.Fatalf("without a guard: %v, delivered %d", err, delivered)
	}

	guard := &loopRecorder{underlay: map[netip.Addr]bool{netip.MustParseAddr("203.0.113.9"): true}, dropped: map[forwarding.LoopReason]int{}}
	c.SetLoopGuard(guard)
	delivered = 0
	if err := c.FromTunnel(ctx, n.ID, ipv4(self, "192.168.10.7")); !errors.Is(err, forwarding.ErrHostLoop) || delivered != 0 {
		t.Fatalf("own exit: %v, delivered %d", err, delivered)
	}
	if err := c.FromTunnelBatch(ctx, n.ID, [][]byte{ipv4(self, "192.168.10.8"), ipv4(self, "192.168.10.9")}); !errors.Is(err, forwarding.ErrHostLoop) || delivered != 0 {
		t.Fatalf("own exit in a batch: %v, delivered %d", err, delivered)
	}
	if err := c.TCPIngress(n.ID, tcpv4(self, "192.168.10.7")); !errors.Is(err, forwarding.ErrHostLoop) {
		t.Fatalf("own exit, TCP: %v", err)
	}
	if guard.dropped[forwarding.LoopOwnExit] != 4 || guard.network != n.ID {
		t.Fatalf("own exit counted %v in %s", guard.dropped, guard.network)
	}

	// To the Agent's underlay address, the packet is dropped before an
	// exit, here a, takes it; another address of the same exit is sent.
	sent = 0
	if err := c.FromTunnel(ctx, n.ID, ipv4(self, "203.0.113.9")); !errors.Is(err, forwarding.ErrHostLoop) || sent != 0 {
		t.Fatalf("agent traffic: %v, sent %d", err, sent)
	}
	if err := c.TCPIngress(n.ID, tcpv4(self, "203.0.113.9")); !errors.Is(err, forwarding.ErrHostLoop) {
		t.Fatalf("agent traffic, TCP: %v", err)
	}
	// The Agent's own connection keeps its underlay source.
	if err := c.FromTunnel(ctx, n.ID, ipv4("198.51.100.3", "203.0.113.9")); !errors.Is(err, forwarding.ErrHostLoop) {
		t.Fatalf("agent traffic from an underlay source: %v", err)
	}
	if err := c.TCPIngress(n.ID, tcpv4("198.51.100.3", "203.0.113.9")); !errors.Is(err, forwarding.ErrHostLoop) {
		t.Fatalf("agent traffic from an underlay source, TCP: %v", err)
	}
	if guard.dropped[forwarding.LoopAgentTraffic] != 4 {
		t.Fatalf("agent traffic counted %v", guard.dropped)
	}
	if err := c.FromTunnel(ctx, n.ID, ipv4(self, "203.0.113.10")); err != nil || sent != 1 {
		t.Fatalf("other destination of the exit: %v, sent %d", err, sent)
	}
	if err := c.TCPIngress(n.ID, tcpv4(self, "203.0.113.10")); err != nil {
		t.Fatalf("other destination of the exit, TCP: %v", err)
	}
	if guard.dropped[forwarding.LoopOwnExit] != 4 || guard.dropped[forwarding.LoopAgentTraffic] != 4 {
		t.Fatalf("forwarded packets counted as loops: %v", guard.dropped)
	}
	if forwarding.LoopOwnExit.String() != model.LoopOwnExit || forwarding.LoopAgentTraffic.String() != model.LoopAgentTraffic {
		t.Fatal("loop reasons do not name their metric labels")
	}
}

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

type socketTuple struct {
	protocol uint8
	local    uint16
	remote   netip.AddrPort
}

type loopRecorder struct {
	sockets map[socketTuple]bool
	dropped map[forwarding.LoopReason]int
	network model.ID
}

func (l *loopRecorder) Agent(protocol uint8, local uint16, remote netip.AddrPort) bool {
	return l.sockets[socketTuple{protocol, local, remote}]
}
func (l *loopRecorder) Dropped(network model.ID, reason forwarding.LoopReason) {
	l.network = network
	l.dropped[reason]++
}

func tcpv4(src, dst string) []byte { return portsv4(6, src, 40000, dst, 443) }

// portsv4 is a TCP (6) or UDP (17) packet from src:sport to dst:dport.
func portsv4(protocol uint8, src string, sport uint16, dst string, dport uint16) []byte {
	b := ipv4(src, dst)[:20]
	b[9] = protocol
	header := len(b)
	length := 8
	if protocol == 6 {
		length = 20
	}
	b = append(b, make([]byte, length)...)
	binary.BigEndian.PutUint16(b[header:], sport)
	binary.BigEndian.PutUint16(b[header+2:], dport)
	if protocol == 6 {
		b[header+12] = 5 << 4
	}
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	return b
}

// A packet the host routed into the interface that this Agent is the exit
// for, or that is one of the Agent's own sockets', same protocol, source port
// and destination address and port, is dropped and counted by its reason;
// any other packet to the same address is forwarded, and without a guard
// nothing is dropped.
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

	link := socketTuple{6, 40000, netip.MustParseAddrPort("203.0.113.9:443")}
	stun := socketTuple{17, 24752, netip.MustParseAddrPort("203.0.113.9:3478")}
	agentTCP := portsv4(6, self, link.local, "203.0.113.9", link.remote.Port())
	agentUDP := portsv4(17, self, stun.local, "203.0.113.9", stun.remote.Port())
	// Without a guard even the Agent's own socket's packet is forwarded.
	if err := c.FromTunnel(ctx, n.ID, agentTCP); err != nil || sent != 1 {
		t.Fatalf("agent traffic without a guard: %v, sent %d", err, sent)
	}
	if err := c.TCPIngress(n.ID, agentTCP); err != nil {
		t.Fatalf("agent traffic without a guard, TCP: %v", err)
	}

	guard := &loopRecorder{sockets: map[socketTuple]bool{link: true, stun: true}, dropped: map[forwarding.LoopReason]int{}}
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

	// A packet of the Agent's own socket is dropped before an exit, here
	// a, takes it.
	sent = 0
	if err := c.FromTunnel(ctx, n.ID, agentTCP); !errors.Is(err, forwarding.ErrHostLoop) || sent != 0 {
		t.Fatalf("agent traffic: %v, sent %d", err, sent)
	}
	if err := c.TCPIngress(n.ID, agentTCP); !errors.Is(err, forwarding.ErrHostLoop) {
		t.Fatalf("agent traffic, TCP: %v", err)
	}
	if err := c.FromTunnel(ctx, n.ID, agentUDP); !errors.Is(err, forwarding.ErrHostLoop) || sent != 0 {
		t.Fatalf("agent traffic, UDP: %v, sent %d", err, sent)
	}
	// The Agent's own connection keeps its underlay source.
	if err := c.FromTunnel(ctx, n.ID, portsv4(6, "198.51.100.3", link.local, "203.0.113.9", link.remote.Port())); !errors.Is(err, forwarding.ErrHostLoop) {
		t.Fatalf("agent traffic from an underlay source: %v", err)
	}
	if guard.dropped[forwarding.LoopAgentTraffic] != 4 {
		t.Fatalf("agent traffic counted %v", guard.dropped)
	}
	// The same address on another port, from another port, of the other
	// protocol, without ports, or another address: none is the Agent's.
	for _, other := range [][]byte{
		portsv4(6, self, link.local, "203.0.113.9", 22),
		portsv4(6, self, link.local+1, "203.0.113.9", link.remote.Port()),
		portsv4(17, self, link.local, "203.0.113.9", link.remote.Port()),
		portsv4(6, self, stun.local, "203.0.113.9", stun.remote.Port()),
		ipv4(self, "203.0.113.9"),
		portsv4(6, self, link.local, "203.0.113.10", link.remote.Port()),
	} {
		if err := c.FromTunnel(ctx, n.ID, other); err != nil {
			t.Fatalf("not the Agent's own traffic: %v", err)
		}
	}
	if sent != 6 {
		t.Fatalf("other traffic: sent %d of 6", sent)
	}
	if err := c.TCPIngress(n.ID, portsv4(6, self, link.local, "203.0.113.9", 22)); err != nil {
		t.Fatalf("other port of a Link peer, TCP: %v", err)
	}
	if guard.dropped[forwarding.LoopOwnExit] != 4 || guard.dropped[forwarding.LoopAgentTraffic] != 4 {
		t.Fatalf("forwarded packets counted as loops: %v", guard.dropped)
	}
	if forwarding.LoopOwnExit.String() != model.LoopOwnExit || forwarding.LoopAgentTraffic.String() != model.LoopAgentTraffic {
		t.Fatal("loop reasons do not name their metric labels")
	}
}

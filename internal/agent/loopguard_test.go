package agent

import (
	"crypto/ed25519"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/sockets"
)

// A network that starts to loop records one event, however many packets it
// drops, and records one again only after a quiet period; each network and
// reason counts on its own, and configured networks report zeros.
func TestLoopGuardCountsAndRecordsOnce(t *testing.T) {
	var mu sync.Mutex
	var events []model.AgentEvent
	g := newLoopGuard(sockets.NewRegistry(), func(e model.AgentEvent) { mu.Lock(); events = append(events, e); mu.Unlock() })
	network, other := model.ID("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1"), model.ID("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa2")
	for range 1000 {
		g.Dropped(network, forwarding.LoopAgentTraffic)
	}
	g.Dropped(network, forwarding.LoopOwnExit)
	if len(events) != 2 {
		t.Fatalf("%d events for two loops starting", len(events))
	}
	for _, e := range events {
		if e.Kind != model.EventRoutingLoop || e.NetworkID != network || !strings.Contains(e.Reason, "dropped") {
			t.Fatalf("event %+v", e)
		}
	}
	if !strings.Contains(events[0].Reason, "--fwmark") || !strings.Contains(events[1].Reason, "exit") {
		t.Fatalf("event texts do not say what happened: %q, %q", events[0].Reason, events[1].Reason)
	}
	// The controller refuses a report with a longer event reason.
	for _, e := range events {
		if len(e.Reason) > 256 {
			t.Fatalf("event reason of %d bytes, past the controller's 256: %q", len(e.Reason), e.Reason)
		}
	}
	// After a quiet period the loop starting again is a new event.
	value, _ := g.counts.Load(loopKey{network, forwarding.LoopAgentTraffic})
	value.(*loopCount).last.Store(time.Now().Add(-loopQuiet - time.Second).UnixNano())
	g.Dropped(network, forwarding.LoopAgentTraffic)
	if len(events) != 3 {
		t.Fatalf("%d events after a quiet period", len(events))
	}
	counters := map[string]uint64{}
	g.counters(counters, []model.NetworkConfig{{ID: network}, {ID: other}})
	want := map[string]uint64{
		"loop_dropped_packets/" + string(network) + "/agent_traffic_routed_into_tun":      1001,
		"loop_dropped_packets/" + string(network) + "/tun_packet_routed_back_to_own_exit": 1,
		"loop_dropped_packets/" + string(other) + "/agent_traffic_routed_into_tun":        0,
		"loop_dropped_packets/" + string(other) + "/tun_packet_routed_back_to_own_exit":   0,
	}
	if len(counters) != len(want) {
		t.Fatalf("counters %v", counters)
	}
	for k, v := range want {
		if counters[k] != v {
			t.Fatalf("%s = %d, want %d (all: %v)", k, counters[k], v, counters)
		}
		if n, reason, ok := model.ParseLoopCounter(k); !ok || (n != network && n != other) || !strings.Contains(k, reason) {
			t.Fatalf("counter %s does not parse", k)
		}
	}
}

// The guard exists only when the Agent's sockets are kept out of its
// interfaces, which puts a Registry in their hooks; it then matches exactly
// the tuples the Registry holds.
func TestLoopGuardOnlyWithASocketPolicy(t *testing.T) {
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 7
	plain, err := NewDataPlane(t.Context(), ed25519.NewKeyFromSeed(seed), DataPlaneOptions{BindHost: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if plain.loop != nil {
		t.Fatal("a loop guard without --fwmark or --bind-interface")
	}
	registry := sockets.NewRegistry()
	ctx := sockets.With(t.Context(), sockets.Hooks{Registry: registry})
	marked, err := NewDataPlane(ctx, ed25519.NewKeyFromSeed(seed), DataPlaneOptions{BindHost: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer marked.Close()
	if marked.loop == nil {
		t.Fatal("no loop guard with a socket policy")
	}
	peer := netip.MustParseAddrPort("198.51.100.1:24752")
	remove := registry.Add(sockets.Tuple{Protocol: sockets.TCP, Local: 40000, Remote: peer})
	if !marked.loop.Agent(sockets.TCP, 40000, peer) {
		t.Fatal("a held socket is not the Agent's")
	}
	for _, other := range []struct {
		protocol uint8
		local    uint16
		remote   netip.AddrPort
	}{
		{sockets.UDP, 40000, peer},
		{sockets.TCP, 40001, peer},
		{sockets.TCP, 40000, netip.MustParseAddrPort("198.51.100.1:22")},
		{sockets.TCP, 40000, netip.MustParseAddrPort("198.51.100.2:24752")},
	} {
		if marked.loop.Agent(other.protocol, other.local, other.remote) {
			t.Fatalf("%+v is not a socket of the Agent", other)
		}
	}
	remove()
	if marked.loop.Agent(sockets.TCP, 40000, peer) {
		t.Fatal("a closed socket is still the Agent's")
	}
}

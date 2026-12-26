package agent

import (
	"context"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/model"
)

// A network that starts to loop records one event, however many packets it
// drops, and records one again only after a quiet period; each network and
// reason counts on its own, and configured networks report zeros.
func TestLoopGuardCountsAndRecordsOnce(t *testing.T) {
	var mu sync.Mutex
	var events []model.AgentEvent
	g := newLoopGuard(func(e model.AgentEvent) { mu.Lock(); events = append(events, e); mu.Unlock() })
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

// The underlay addresses are the Links' peers, the controllers dialed and
// the STUN servers probed, each kept to its bound.
func TestLoopGuardUnderlayAddresses(t *testing.T) {
	g := newLoopGuard(func(model.AgentEvent) {})
	links := []model.LinkStatus{{Remote: "198.51.100.1:24752"}, {Remote: "[2001:db8::1]:24752"}, {Remote: "198.51.100.1:443"}, {Remote: "not an address"}}
	g.controller(netip.MustParseAddr("::ffff:192.0.2.10"))
	for i := range recentSTUN + 1 {
		g.stunServer(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}))
	}
	done := make(chan struct{})
	runCtx, stop := context.WithCancel(t.Context())
	go func() { g.run(runCtx, func() []model.LinkStatus { return links }); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for !g.Underlay(netip.MustParseAddr("198.51.100.1")) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	stop()
	<-done
	for _, ip := range []string{"198.51.100.1", "2001:db8::1", "192.0.2.10", "::ffff:192.0.2.10", "203.0.113.1", "203.0.113.32"} {
		if !g.Underlay(netip.MustParseAddr(ip)) {
			t.Errorf("%s is not an underlay address: %v", ip, g.underlayAddresses())
		}
	}
	for _, ip := range []string{"203.0.113.0", "198.51.100.2", "100.96.0.1"} {
		if g.Underlay(netip.MustParseAddr(ip)) {
			t.Errorf("%s is an underlay address", ip)
		}
	}
}

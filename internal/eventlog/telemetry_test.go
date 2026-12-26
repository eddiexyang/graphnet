package eventlog

import (
	"github.com/eddiexyang/graphnet/internal/model"
	"testing"
)

func TestTelemetryRingWrap(t *testing.T) {
	l := New()
	m, _, _ := l.Totals()
	if n, ok := m[model.EventLinkDown]; !ok || n != 0 {
		t.Fatal(m)
	}
	l.Add(model.AgentEvent{Kind: model.EventLinkDown, Reason: "timeout"})
	for range Size {
		l.Add(model.AgentEvent{Kind: model.EventLinkUp})
	}
	m, _, down := l.Totals()
	if m[model.EventLinkDown] != 1 || down[0] != 1 || m[model.EventLinkUp] != Size {
		t.Fatal(m, down)
	}
}

// Events keep the eleven keys of v0.2.13, which controllers up to v0.2.14
// require; routing loops are counted apart, and other kinds as "other".
func TestTotalsKeepTheV0213Layout(t *testing.T) {
	v0213 := []string{"link_up", "link_down", "link_selected", "link_deselected", "link_held", "link_recovered", "edge_damped", "mtu_error", "handshake_failed", "routes", "other"}
	l := New()
	l.Add(model.AgentEvent{Kind: model.EventRoutingLoop})
	l.Add(model.AgentEvent{Kind: model.EventRoutingLoop})
	l.Add(model.AgentEvent{Kind: "made_up"})
	events, loops, _ := l.Totals()
	if len(events) != len(v0213) {
		t.Fatalf("%d event keys, want %d: %v", len(events), len(v0213), events)
	}
	for _, k := range v0213 {
		if _, ok := events[k]; !ok {
			t.Fatalf("no %q among %v", k, events)
		}
	}
	if loops != 2 || events["other"] != 1 {
		t.Fatalf("loops %d, other %d; want 2 and 1", loops, events["other"])
	}
}

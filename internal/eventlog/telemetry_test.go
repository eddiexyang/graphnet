package eventlog

import (
	"github.com/eddiexyang/graphnet/internal/model"
	"testing"
)

func TestTelemetryRingWrap(t *testing.T) {
	l := New()
	m, _ := l.Totals()
	if n, ok := m[model.EventLinkDown]; !ok || n != 0 {
		t.Fatal(m)
	}
	l.Add(model.AgentEvent{Kind: model.EventLinkDown, Reason: "timeout"})
	for range Size {
		l.Add(model.AgentEvent{Kind: model.EventLinkUp})
	}
	m, down := l.Totals()
	if m[model.EventLinkDown] != 1 || down[0] != 1 || m[model.EventLinkUp] != Size {
		t.Fatal(m, down)
	}
}

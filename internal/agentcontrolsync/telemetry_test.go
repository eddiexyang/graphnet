package agentcontrolsync

import (
	"github.com/eddiexyang/graphnet/internal/model"
	"testing"
	"time"
)

func TestTelemetryIdle(t *testing.T) {
	a := model.AgentReport{Links: []model.LinkStatus{{LinkID: "a", ProbeWindow: true}}}
	b := model.AgentReport{Links: []model.LinkStatus{{LinkID: "a", ProbeWindow: true, RecentSuccess: 1}}, Telemetry: &model.ProcessTelemetry{}}
	if reportChanged(a, b) || idleReportInterval > 10*time.Second {
		t.Fatal("unexpected cadence")
	}
	b.Links[0].Active = true
	if !reportChanged(a, b) {
		t.Fatal("selection change suppressed")
	}
}

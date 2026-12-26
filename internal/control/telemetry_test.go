package control

import (
	"github.com/eddiexyang/graphnet/internal/model"
	"testing"
)

func TestTelemetryRestart(t *testing.T) {
	c := model.LinkCounters{RX: 23}
	tel := &model.ProcessTelemetry{Links: []model.LinkCounters{c}, Events: map[string]uint64{}}
	for _, k := range model.EventKinds {
		tel.Events[k] = 0
	}
	allowed := map[LinkMetricKey]bool{{}: true}
	for _, rx := range []uint64{23, 40, 1} {
		tel.Links[0].RX = rx
		var a AgentMetrics
		a.Status.Telemetry = tel
		loadProcessMetrics(&a, allowed)
		if a.LinkTotals[LinkMetricKey{}].RXBytes != rx {
			t.Fatal(a.LinkTotals)
		}
	}
	edges := map[[2]model.ID]model.Edge{{}: {Transports: []model.Transport{""}}}
	if c, problems := cleanTelemetry(nil, edges); c != nil || problems != nil {
		t.Fatal("legacy telemetry changed")
	}
	if c, problems := cleanTelemetry(tel, edges); len(problems) != 0 || len(c.Links) != 1 {
		t.Fatal("valid telemetry dropped:", problems)
	}
	tel.Links[0].Probes[1].Success++
	if c, problems := cleanTelemetry(tel, edges); len(problems) != 1 || len(c.Links) != 0 || len(c.Events) != len(model.EventKinds)+1 {
		t.Fatal("bad totals kept, or the rest dropped:", problems, c)
	}
}

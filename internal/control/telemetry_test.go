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
	if validateTelemetry(nil, edges) != nil || validateTelemetry(tel, edges) != nil {
		t.Fatal("legacy or new rejected")
	}
	tel.Links[0].Probes[1].Success++
	if validateTelemetry(tel, edges) == nil {
		t.Fatal("bad totals")
	}
}

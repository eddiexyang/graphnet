package controlmetrics

import (
	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/model"
	"testing"
)

func TestTelemetryLabels(t *testing.T) {
	c := model.LinkCounters{CounterKey: model.CounterKey{NetworkID: "n", EdgeID: "e", Transport: "udp", Accepted: true}}
	c.Probes[1] = model.ProbeCounters{Sent: 2, Success: 1, Timeout: 1}
	a := control.AgentMetrics{ID: "a"}
	a.Status.Telemetry = &model.ProcessTelemetry{Links: []model.LinkCounters{c}}
	f := scrape(t, stubSource{snap: control.MetricsSnapshot{Agents: []control.AgentMetrics{a, {ID: "legacy"}}}})
	name := "graphnet_link_probes_timeout_total"
	v, ok := metricValue(t, f, name, map[string]string{"agent_id": "a", "network_id": "n", "edge_id": "e", "transport": "udp", "role": "acceptor", "selected": "true"})
	if !ok || v != 1 || len(f[name].Metric) != 2 || len(f["graphnet_link_probe_rtt_seconds"].Metric) != 2 {
		t.Fatal(v, ok)
	}
}

package controlmetrics

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	prommodel "github.com/prometheus/common/model"
)

type stubSource struct {
	snap control.MetricsSnapshot
	err  error
}

func (s stubSource) Metrics() (control.MetricsSnapshot, error) {
	return s.snap, s.err
}

func scrape(t *testing.T, src Source) map[string]*dto.MetricFamily {
	t.Helper()
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	Handler(src).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d, want 200; body:\n%s", rec.Code, rec.Body.String())
	}
	parser := expfmt.NewTextParser(prommodel.UTF8Validation)
	families, err := parser.TextToMetricFamilies(strings.NewReader(rec.Body.String()))
	if err != nil {
		t.Fatalf("parse metrics exposition: %v\nbody:\n%s", err, rec.Body.String())
	}
	return families
}

func metricValue(t *testing.T, families map[string]*dto.MetricFamily, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	mf, ok := families[name]
	if !ok {
		return 0, false
	}
	for _, m := range mf.GetMetric() {
		if matchLabels(m.GetLabel(), labels) {
			if m.Gauge != nil {
				return m.Gauge.GetValue(), true
			}
			if m.Counter != nil {
				return m.Counter.GetValue(), true
			}
		}
	}
	return 0, false
}

func matchLabels(got []*dto.LabelPair, want map[string]string) bool {
	if len(got) != len(want) {
		return false
	}
	for _, lp := range got {
		if v, ok := want[lp.GetName()]; !ok || v != lp.GetValue() {
			return false
		}
	}
	return true
}

func TestCollectorSourceErrorDegradesGracefully(t *testing.T) {
	families := scrape(t, stubSource{
		snap: control.MetricsSnapshot{Version: "v0.9.9-test"},
		err:  errors.New("db unavailable"),
	})
	if v, ok := metricValue(t, families, "graphnet_build_info", map[string]string{"version": "v0.9.9-test"}); !ok || v != 1 {
		t.Fatalf("graphnet_build_info = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_metrics_source_up", map[string]string{}); !ok || v != 0 {
		t.Fatalf("graphnet_metrics_source_up = (%v, %v), want (0, true)", v, ok)
	}
	if _, ok := families["graphnet_agent_connected"]; ok {
		t.Fatal("unexpected agent metrics emitted when source failed")
	}
}

func TestCollectorAggregationHeldOfflineAndResources(t *testing.T) {
	netID := testutil.ID(1)
	edge1 := testutil.ID(2)
	edge2 := testutil.ID(3)
	agentA := testutil.ID(10)
	agentB := testutil.ID(11)

	now := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	since := now.Add(-2 * time.Minute)
	cpu := 12.5

	snap := control.MetricsSnapshot{
		Version:      "v0.2.11-test",
		HasCluster:   true,
		IsLeader:     true,
		ReportErrors: 4,
		Edges: []control.EdgeInfo{
			{NetworkID: netID, NetworkName: "mesh-a", EdgeID: edge1, AgentA: agentA, AgentB: agentB},
			{NetworkID: netID, NetworkName: "mesh-a", EdgeID: edge2, AgentA: agentA, AgentB: agentB},
		},
		Agents: []control.AgentMetrics{
			{
				ID:   agentA,
				Name: "node-a",
				Status: model.AgentStatus{
					AgentID:    agentA,
					Connected:  true,
					LastSeen:   now,
					ReportedAt: now,
					AgentReport: model.AgentReport{
						Version:         "v0.2.11",
						AppliedRevision: 42,
						ConfigError:     "",
						RuntimeError:    "tun busy",
						Resources: &model.ResourceUsage{
							CPUPercent:    &cpu,
							LogicalCPUs:   2,
							GoMemoryBytes: 64 << 20,
							HeapBytes:     32 << 20,
							Goroutines:    99,
							UptimeSeconds: 3600,
						},
						Counters: map[string]uint64{
							"session_retained_bytes": 16 << 20,
						},
						Links: []model.LinkStatus{
							// Two links with identical (edge, transport, state) must aggregate without 500.
							{NetworkID: netID, EdgeID: edge1, LinkID: "l1", Transport: model.TCP, State: model.LinkDialing},
							{NetworkID: netID, EdgeID: edge1, LinkID: "l2", Transport: model.TCP, State: model.LinkDialing},
							// Active held link (Unhealthy, !Healthy): exports quality metrics, edge_up stays 0.
							{
								NetworkID: netID, EdgeID: edge1, LinkID: "l3", Transport: model.TCP,
								State: model.LinkHeld, Active: true, Healthy: false, Unhealthy: true,
								Accepted: false, RTTMillis: 35.5, Loss: 0.12, Since: since,
								StreamSessions: 7, Flaps: 3,
							},
							// Edge 2: healthy accepted active link -> edge_up=1, RTT suppressed because Accepted=true.
							{
								NetworkID: netID, EdgeID: edge2, LinkID: "l4", Transport: model.UDP,
								State: model.LinkSelected, Active: true, Healthy: true, Accepted: true,
								RTTMillis: 20.0, Loss: 0.01, Since: since,
							},
							// Empty and unknown states map to "unknown" and "other".
							{NetworkID: netID, EdgeID: edge2, LinkID: "l5", Transport: model.UDP, State: ""},
							{NetworkID: netID, EdgeID: edge2, LinkID: "l6", Transport: model.UDP, State: model.LinkState("weird")},
						},
					},
				},
				LinkTotals: map[control.LinkMetricKey]control.LinkTotals{
					{NetworkID: netID, EdgeID: edge1, Transport: model.TCP}: {RXBytes: 1000, TXBytes: 2000, Dropped: 11, MTUErrors: 2},
				},
				Events: map[string]uint64{
					model.EventLinkHeld: 3,
				},
				Counters: map[string]uint64{
					"session_hop_failures":        5,
					"mux_resent_frames":           19,
					"tcp_access_refused_remote":   2,
					"peer_packets_dropped_loop":   4,
					"handshake_failed_timeout":    8,
					"relay_forwarded_bytes":       123456,
					"mtu_dropped":                 1,
				},
				LinkStateCounters: map[string]uint64{
					"spf_runs":           15,
					"route_apply_errors": 1,
				},
			},
			{
				ID:   agentB,
				Name: "node-b",
				Status: model.AgentStatus{
					AgentID:    agentB,
					Connected:  false,
					LastSeen:   now.Add(-5 * time.Minute),
					ReportedAt: now.Add(-5 * time.Minute),
					AgentReport: model.AgentReport{
						Version: "v0.2.10",
						Links: []model.LinkStatus{
							// Offline links must NOT appear in graphnet_links or edge_active_*.
							{NetworkID: netID, EdgeID: edge1, LinkID: "off1", Transport: model.TCP, State: model.LinkSelected, Active: true, Healthy: true},
						},
					},
				},
			},
		},
	}

	families := scrape(t, stubSource{snap: snap})

	// Control-plane metrics.
	if v, ok := metricValue(t, families, "graphnet_metrics_source_up", map[string]string{}); !ok || v != 1 {
		t.Fatalf("source_up = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_controller_leader", map[string]string{}); !ok || v != 1 {
		t.Fatalf("controller_leader = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_agent_report_errors_total", map[string]string{}); !ok || v != 4 {
		t.Fatalf("report_errors = (%v, %v), want (4, true)", v, ok)
	}

	// Aggregated dialing links == 2, unknown == 1, other == 1.
	if v, ok := metricValue(t, families, "graphnet_links", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge1), "transport": "tcp", "state": "dialing",
	}); !ok || v != 2 {
		t.Fatalf("graphnet_links dialing = (%v, %v), want (2, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_links", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge2), "transport": "udp", "state": "unknown",
	}); !ok || v != 1 {
		t.Fatalf("graphnet_links unknown = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_links", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge2), "transport": "udp", "state": "other",
	}); !ok || v != 1 {
		t.Fatalf("graphnet_links other = (%v, %v), want (1, true)", v, ok)
	}

	// Held link exports quality metrics, while edge_up == 0.
	if v, ok := metricValue(t, families, "graphnet_edge_up", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge1),
	}); !ok || v != 0 {
		t.Fatalf("held edge_up = (%v, %v), want (0, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_edge_active_rtt_seconds", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge1),
	}); !ok || v != 0.0355 {
		t.Fatalf("held active_rtt_seconds = (%v, %v), want (0.0355, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_edge_active_loss_ratio", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge1),
	}); !ok || v != 0.12 {
		t.Fatalf("held active_loss_ratio = (%v, %v), want (0.12, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_edge_active_stream_sessions", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge1),
	}); !ok || v != 7 {
		t.Fatalf("held active_stream_sessions = (%v, %v), want (7, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_edge_active_flaps", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge1),
	}); !ok || v != 3 {
		t.Fatalf("held active_flaps = (%v, %v), want (3, true)", v, ok)
	}

	// Accepted edge2: edge_up == 1, RTT suppressed.
	if v, ok := metricValue(t, families, "graphnet_edge_up", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge2),
	}); !ok || v != 1 {
		t.Fatalf("healthy edge2 edge_up = (%v, %v), want (1, true)", v, ok)
	}
	if _, ok := metricValue(t, families, "graphnet_edge_active_rtt_seconds", map[string]string{
		"agent_id": string(agentA), "network_id": string(netID), "edge_id": string(edge2),
	}); ok {
		t.Fatal("accepted link should not emit graphnet_edge_active_rtt_seconds")
	}

	// Offline agentB filtering.
	if v, ok := metricValue(t, families, "graphnet_agent_connected", map[string]string{"agent_id": string(agentB)}); !ok || v != 0 {
		t.Fatalf("offline agent_connected = (%v, %v), want (0, true)", v, ok)
	}
	if _, ok := metricValue(t, families, "graphnet_agent_last_report_timestamp_seconds", map[string]string{"agent_id": string(agentB)}); ok {
		t.Fatal("offline agent should not emit last_report_timestamp_seconds")
	}
	if _, ok := metricValue(t, families, "graphnet_links", map[string]string{
		"agent_id": string(agentB), "network_id": string(netID), "edge_id": string(edge1), "transport": "tcp", "state": "selected",
	}); ok {
		t.Fatal("offline agent should not emit graphnet_links")
	}
	if v, ok := metricValue(t, families, "graphnet_edge_up", map[string]string{
		"agent_id": string(agentB), "network_id": string(netID), "edge_id": string(edge1),
	}); !ok || v != 0 {
		t.Fatalf("offline agentB edge_up = (%v, %v), want (0, true)", v, ok)
	}

	// Resources & data-plane counters on online agentA.
	if v, ok := metricValue(t, families, "graphnet_agent_cpu_percent", map[string]string{"agent_id": string(agentA)}); !ok || v != 12.5 {
		t.Fatalf("cpu_percent = (%v, %v), want (12.5, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_agent_session_retained_bytes", map[string]string{"agent_id": string(agentA)}); !ok || v != float64(16<<20) {
		t.Fatalf("session_retained_bytes = (%v, %v), want (16MiB, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_agent_runtime_error", map[string]string{"agent_id": string(agentA)}); !ok || v != 1 {
		t.Fatalf("runtime_error = (%v, %v), want (1, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_agent_peer_packets_dropped_total", map[string]string{"agent_id": string(agentA), "reason": "loop"}); !ok || v != 4 {
		t.Fatalf("peer_packets_dropped loop = (%v, %v), want (4, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_agent_handshake_failures_total", map[string]string{"agent_id": string(agentA), "reason": "timeout"}); !ok || v != 8 {
		t.Fatalf("handshake_failures timeout = (%v, %v), want (8, true)", v, ok)
	}
	if v, ok := metricValue(t, families, "graphnet_agent_linkstate_spf_runs_total", map[string]string{"agent_id": string(agentA)}); !ok || v != 15 {
		t.Fatalf("spf_runs = (%v, %v), want (15, true)", v, ok)
	}
}

func TestCollectorStandaloneOmitsLeaderMetric(t *testing.T) {
	families := scrape(t, stubSource{
		snap: control.MetricsSnapshot{Version: "v0.2.11", HasCluster: false},
	})
	if _, ok := families["graphnet_controller_leader"]; ok {
		t.Fatal("standalone mode must not emit graphnet_controller_leader")
	}
}

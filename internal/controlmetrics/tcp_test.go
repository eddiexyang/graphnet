package controlmetrics

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// The kernel's TCP counts are exported for the fields an Agent's kernel
// filled, and not at all for an Agent that reports none: no counter shows a
// 0 nobody measured.
func TestTCPCountersOnlyForFilledFields(t *testing.T) {
	netID, edge := testutil.ID(1), testutil.ID(2)
	older, current, previous := testutil.ID(10), testutil.ID(11), testutil.ID(12)
	key := control.LinkMetricKey{NetworkID: netID, EdgeID: edge, Transport: model.TCP}
	withoutRTO := model.TCPSndCwnd | model.TCPRetransSegs | model.TCPRetransBytes | model.TCPDSACKDups | model.TCPDataSegsOut | model.TCPBytesSent
	agent := func(id model.ID, totals control.LinkTotals, link *model.TCPInfo) control.AgentMetrics {
		return control.AgentMetrics{
			ID: id, Name: string(id),
			Status: model.AgentStatus{AgentID: id, Connected: true, LastSeen: time.Now(), ReportedAt: time.Now(), AgentReport: model.AgentReport{
				Links: []model.LinkStatus{{NetworkID: netID, EdgeID: edge, LinkID: "l-" + string(id), Transport: model.TCP, Active: true, Healthy: true, State: model.LinkSelected, TCP: link}},
			}},
			LinkTotals: map[control.LinkMetricKey]control.LinkTotals{key: totals},
		}
	}
	snap := control.MetricsSnapshot{Agents: []control.AgentMetrics{
		// A kernel before Linux 6.7: no tcpi_total_rto and the two after it.
		agent(older, control.LinkTotals{TCP: true, TCPCounters: model.TCPCounters{Fields: withoutRTO, RetransSegs: 7, RetransBytes: 7000}},
			&model.TCPInfo{SndCwnd: 20, TCPCounters: model.TCPCounters{Fields: withoutRTO}}),
		agent(current, control.LinkTotals{TCP: true, TCPCounters: model.TCPCounters{Fields: withoutRTO | model.TCPRTOs | model.TCPRTORecoveries | model.TCPRTOTime, RTOs: 2, RTOTimeMs: 1500}},
			&model.TCPInfo{SndCwnd: 30, TCPCounters: model.TCPCounters{Fields: withoutRTO}}),
		// An Agent up to v0.2.13 reports no TCP counts.
		agent(previous, control.LinkTotals{RXBytes: 10}, nil),
	}}
	families := scrape(t, stubSource{snap: snap})
	labels := func(id model.ID) map[string]string {
		return map[string]string{"agent_id": string(id), "network_id": string(netID), "edge_id": string(edge), "transport": "tcp"}
	}
	for _, tc := range []struct {
		name  string
		agent model.ID
		want  float64
		found bool
	}{
		{"graphnet_link_tcp_retransmitted_segments_total", older, 7, true},
		{"graphnet_link_tcp_retransmitted_bytes_total", older, 7000, true},
		{"graphnet_link_tcp_rto_total", older, 0, false},
		{"graphnet_link_tcp_rto_recoveries_total", older, 0, false},
		{"graphnet_link_tcp_rto_recovery_seconds_total", older, 0, false},
		{"graphnet_link_tcp_cwnd_segments", older, 20, true},
		{"graphnet_link_tcp_rto_total", current, 2, true},
		{"graphnet_link_tcp_rto_recovery_seconds_total", current, 1.5, true},
		{"graphnet_link_tcp_retransmitted_segments_total", previous, 0, false},
		{"graphnet_link_tcp_cwnd_segments", previous, 0, false},
	} {
		got, found := metricValue(t, families, tc.name, labels(tc.agent))
		if found != tc.found || got != tc.want {
			t.Errorf("%s of %s: %v (found %v), want %v (found %v)", tc.name, tc.agent, got, found, tc.want, tc.found)
		}
	}
}

// A sum of TCP counts has a field only where every part has it.
func TestTCPCountersSumKeepsCommonFields(t *testing.T) {
	var c model.LinkCounters
	c.Add(model.LinkCounters{TCP: true, TCPCounters: model.TCPCounters{Fields: model.TCPRetransSegs | model.TCPRTOs, RetransSegs: 1, RTOs: 1}})
	c.Add(model.LinkCounters{TCP: true, TCPCounters: model.TCPCounters{Fields: model.TCPRetransSegs, RetransSegs: 2}})
	c.Add(model.LinkCounters{RX: 5})
	if !c.TCP || c.TCPCounters.Fields != model.TCPRetransSegs || c.TCPCounters.RetransSegs != 3 {
		t.Fatalf("sum %+v", c)
	}
}

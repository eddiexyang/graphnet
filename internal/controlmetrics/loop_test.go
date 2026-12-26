package controlmetrics

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// graphnet_agent_loop_dropped_packets_total carries the network and a
// reason that says what happened.
func TestLoopDroppedPacketsMetric(t *testing.T) {
	agent, network := testutil.ID(1), testutil.ID(2)
	snap := control.MetricsSnapshot{Agents: []control.AgentMetrics{{
		ID: agent, Name: "a",
		Status: model.AgentStatus{AgentID: agent, Connected: true, LastSeen: time.Now(), ReportedAt: time.Now()},
		Counters: map[string]uint64{
			model.LoopCounter(network, model.LoopOwnExit):      2,
			model.LoopCounter(network, model.LoopAgentTraffic): 5,
		},
	}}}
	families := scrape(t, stubSource{snap: snap})
	for reason, want := range map[string]float64{"tun_packet_routed_back_to_own_exit": 2, "agent_traffic_routed_into_tun": 5} {
		got, found := metricValue(t, families, "graphnet_agent_loop_dropped_packets_total", map[string]string{"agent_id": string(agent), "network_id": string(network), "reason": reason})
		if !found || got != want {
			t.Errorf("%s: %v (found %v), want %v", reason, got, found, want)
		}
	}
}

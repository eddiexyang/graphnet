package control

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// An Agent's looping packets are metered per network and reason like its
// other counters; a name that is not one of them is not.
func TestMetricsLoopDroppedPackets(t *testing.T) {
	_, s, state := openMetricsTestServer(t, true)
	aid := state.Agents[0].ID
	network := state.Networks[0].ID
	own, agentTraffic := model.LoopCounter(network, model.LoopOwnExit), model.LoopCounter(network, model.LoopAgentTraffic)
	bogus := model.LoopCounter(network, "made_up")
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	record := func(counters map[string]uint64, at time.Time) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.recordMetricsLocked(aid, model.AgentReport{Counters: counters}, at)
	}
	record(map[string]uint64{own: 0, agentTraffic: 3}, t0)
	record(map[string]uint64{own: 0, agentTraffic: 10, bogus: 7}, t0.Add(time.Second))
	record(map[string]uint64{own: 4, agentTraffic: 12, bogus: 9}, t0.Add(2*time.Second))
	snap, err := s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	am := findAgentMetrics(t, snap, aid)
	if am.Counters[agentTraffic] != 9 || am.Counters[own] != 4 {
		t.Fatalf("loop counters %v, want %s=9 and %s=4", am.Counters, agentTraffic, own)
	}
	if _, ok := am.Counters[bogus]; ok {
		t.Fatalf("unknown reason metered: %v", am.Counters)
	}
	// An Agent that reports its process totals has them exported as they are.
	var process AgentMetrics
	process.Status.Telemetry = &model.ProcessTelemetry{}
	process.Status.Counters = map[string]uint64{own: 2, agentTraffic: 5, bogus: 7}
	loadProcessMetrics(&process, nil)
	if process.Counters[own] != 2 || process.Counters[agentTraffic] != 5 {
		t.Fatalf("process loop counters %v, want %s=2 and %s=5", process.Counters, own, agentTraffic)
	}
	if _, ok := process.Counters[bogus]; ok {
		t.Fatalf("unknown reason exported from process totals: %v", process.Counters)
	}
	if _, _, ok := model.ParseLoopCounter("loop_dropped_packets/not-an-id/" + model.LoopOwnExit); ok {
		t.Fatal("a counter with an invalid network ID parsed")
	}
}

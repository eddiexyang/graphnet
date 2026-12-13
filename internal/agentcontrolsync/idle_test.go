package agentcontrolsync

import (
	"slices"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

func TestIdlePublication(t *testing.T) {
	previous := model.AgentReport{Version: "test", AppliedRevision: 3, Links: []model.LinkStatus{{LinkID: "a", Healthy: true, Active: true, RXBytes: 4}, {LinkID: "b", Healthy: true}}}
	next := previous
	next.Links = slices.Clone(previous.Links)
	slices.Reverse(next.Links)
	next.Links[0].RTTMillis = 7
	next.Links[0].Loss = 0.1
	next.Links[0].RXBytes, next.Links[1].TXBytes = 9, 3
	next.Resources = &model.ResourceUsage{UptimeSeconds: 10}
	if reportChanged(previous, next) {
		t.Fatal("idle metrics, counters or order triggered a full report")
	}
	for name, change := range map[string]func(*model.AgentReport){
		"health":    func(r *model.AgentReport) { r.Links[0].Healthy = false },
		"selection": func(r *model.AgentReport) { r.Links[0].Active = true },
		"removal":   func(r *model.AgentReport) { r.Links = r.Links[:1] },
		"revision":  func(r *model.AgentReport) { r.AppliedRevision++ },
		"error":     func(r *model.AgentReport) { r.RuntimeError = "tunnel unavailable" },
		"routes":    func(r *model.AgentReport) { r.LinkState = &model.LinkStateReport{RouteHash: "1"} },
	} {
		r := next
		r.Links = slices.Clone(next.Links)
		change(&r)
		if !reportChanged(previous, r) {
			t.Fatalf("suppressed %s update", name)
		}
	}
	c := &Client{endpointsChanged: make(chan struct{}, 1)}
	endpoint := model.Endpoint{ID: "11111111111111111111111111111111", Transport: model.UDP, Source: model.Observed, URL: "udp://192.0.2.1:24752", ExpiresAt: time.Now().Add(2 * time.Minute)}
	publish := func(e []model.Endpoint, want bool) {
		t.Helper()
		if err := c.SetEndpoints(e); err != nil {
			t.Fatal(err)
		}
		select {
		case <-c.endpointsChanged:
			if !want {
				t.Fatal("redundant endpoint publication")
			}
		default:
			if want {
				t.Fatal("missing endpoint publication")
			}
		}
	}
	publish(nil, true)
	publish(nil, false)
	publish([]model.Endpoint{endpoint}, true)
	publish([]model.Endpoint{endpoint}, false)
	endpoint.ExpiresAt = endpoint.ExpiresAt.Add(20 * time.Second)
	publish([]model.Endpoint{endpoint}, false)
	endpoint.URL = "udp://192.0.2.1:24753"
	publish([]model.Endpoint{endpoint}, true)
	publish(nil, true)
}

// Someone watching live telemetry sees RTT, loss and traffic as they move.
func TestMetricsChanged(t *testing.T) {
	sent := model.AgentReport{Links: []model.LinkStatus{{LinkID: "a", RTTMillis: 10, RXBytes: 5}, {LinkID: "b", RTTMillis: 20}}}
	same := sent
	same.Links = slices.Clone(sent.Links)
	slices.Reverse(same.Links)
	same.Links[0].Received = time.Now() // arrivals alone are not shown
	if metricsChanged(sent, same) {
		t.Fatal("unchanged metrics")
	}
	for name, change := range map[string]func(*model.LinkStatus){
		"rtt":  func(l *model.LinkStatus) { l.RTTMillis = 10.5 },
		"loss": func(l *model.LinkStatus) { l.Loss = 0.01 },
		"rx":   func(l *model.LinkStatus) { l.RXBytes++ },
		"tx":   func(l *model.LinkStatus) { l.TXBytes++ },
		"new":  func(l *model.LinkStatus) { l.LinkID = "c" },
	} {
		next := sent
		next.Links = slices.Clone(sent.Links)
		change(&next.Links[0])
		if !metricsChanged(sent, next) {
			t.Fatalf("%s change not reported", name)
		}
	}
	// Arrival times never trigger a full report: they change constantly.
	moved := sent
	moved.Links = slices.Clone(sent.Links)
	moved.Links[0].Received = time.Now()
	if reportChanged(sent, moved) {
		t.Fatal("an arrival time triggered a full report")
	}
}

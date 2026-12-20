package agent

import (
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"sync"
	"testing"
)

func TestTelemetrySettlement(t *testing.T) {
	var r linkRegistry
	k := model.CounterKey{EdgeID: "edge"}
	allowed := map[model.CounterKey]bool{k: true}
	c := model.LinkCounters{CounterKey: k, RX: 100}
	c.Probes[1] = model.ProbeCounters{Sent: 1, Pending: 1}
	finish := r.register(new(link.Link), func() model.LinkCounters { return c })
	if r.snapshot(allowed)[0].RX != 100 {
		t.Fatal("missing live bytes")
	}
	c.RX += 20
	var wg sync.WaitGroup
	wg.Go(finish)
	wg.Go(func() {
		if r.snapshot(allowed)[0].RX != 120 {
			t.Error("lost or duplicate tail")
		}
	})
	wg.Wait()
	finish()
	r.register(new(link.Link), func() model.LinkCounters { return model.LinkCounters{CounterKey: k, RX: 5} })()
	got := r.snapshot(allowed)[0]
	if got.RX != 125 || got.Probes[1].Pending != 0 || got.Probes[1].Cancelled != 1 {
		t.Fatalf("settled %+v", got)
	}
}

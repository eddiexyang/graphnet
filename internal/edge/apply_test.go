package edge_test

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/edge"
	"github.com/eddiexyang/graphnet/internal/model"
)

// Applying a configuration takes each Edge's lock while Links of that Edge
// register under it: neither may wait for the other. Configurations arrive
// back to back while the Edge moves between TCP and UDP every few
// milliseconds, so Links keep registering while Apply runs.
func TestApplyWhileLinksRegister(t *testing.T) {
	a, b, snapshots := managerPair(t, 70, edge.Options{}, edge.Options{})
	var revision atomic.Uint64
	var udp atomic.Bool
	var applied [2]atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i, m := range []*edge.Manager{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				transport := model.TCP
				if udp.Load() {
					transport = model.UDP
				}
				snapA, snapB := snapshots(revision.Add(1), transport, nil, false)
				snapshot := snapA
				if m == b {
					snapshot = snapB
				}
				if err := m.Apply(snapshot); err != nil {
					t.Error(err)
					return
				}
				applied[i].Add(1)
			}
		}()
	}
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		udp.Store(!udp.Load())
		beforeA, beforeB := applied[0].Load(), applied[1].Load()
		deadline := time.Now().Add(10 * time.Second)
		for applied[0].Load() == beforeA || applied[1].Load() == beforeB {
			if time.Now().After(deadline) {
				t.Fatal("Apply waits for a Link registering on the same Edge")
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
}

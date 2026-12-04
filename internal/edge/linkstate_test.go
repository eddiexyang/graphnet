package edge

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// Registration delivers link-state readiness while holding the Edge lock, and
// Manager.Apply takes Edge locks while holding the Manager lock. Handler lookup must
// therefore never wait for the Manager lock.
func TestLinkStateCallbacksDoNotTakeMeshLock(t *testing.T) {
	m := &Manager{}
	ready := make(chan struct{}, 1)
	received := make(chan struct{}, 1)
	m.EnableLinkState(LinkStateHandler{
		Ready:   func(model.ID, model.ID) { ready <- struct{}{} },
		Receive: func(model.ID, model.ID, []byte) { received <- struct{}{} },
	})
	g := &Edge{manager: m}
	g.policy.Store(&policy{})

	m.mu.Lock()
	defer m.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.mu.Lock()
		defer g.mu.Unlock()
		g.LinkStateReady(nil)
		g.ReceiveLinkState(nil, nil)
	}()
	for _, ch := range []<-chan struct{}{done, ready, received} {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatal("link-state callback blocked on the Manager lock")
		}
	}
}

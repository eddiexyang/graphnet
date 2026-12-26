package streamproxy

import (
	"context"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
)

// lostHop is a hop whose Edge lost its last Link at lost.
type lostHop struct {
	*abortTestHop
	lost time.Time
}

func (h lostHop) PathLostSince() time.Time { return h.lost }

// orphanedEgress is an egress whose chain failed, waiting for the next one.
func orphanedEgress(t *testing.T, h hop.Hop, lifetime time.Duration) (*End, *Counters) {
	t.Helper()
	counters := &Counters{}
	e := NewEgress(t.Context(), h, func(uint32) {}, counters)
	t.Cleanup(e.Abort)
	e.SetOrphanLifetime(lifetime)
	e.RequestReplay(0) // the chain fails without resetting the session
	return e, counters
}

func doneWithin(e *End, d time.Duration) bool {
	select {
	case <-e.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// An end waits its own orphan lifetime for a chain, no longer.
func TestOrphanLifetimeIsTheEnds(t *testing.T) {
	e, _ := orphanedEgress(t, newAbortTestHop(false), 300*time.Millisecond)
	if doneWithin(e, 150*time.Millisecond) {
		t.Fatal("the end gave up before its orphan lifetime")
	}
	if !doneWithin(e, 2*time.Second) {
		t.Fatal("the end outlived its orphan lifetime")
	}
	if e.Clean() {
		t.Fatal("an end that lost its path ended cleanly")
	}
}

// An end whose chain failed after waiting for its Edge's Links counts its
// orphan lifetime from when the Edge lost them.
func TestOrphanLifetimeCountsFromPathLoss(t *testing.T) {
	const lifetime = 400 * time.Millisecond
	h := lostHop{newAbortTestHop(false), time.Now().Add(-lifetime + 50*time.Millisecond)}
	e, _ := orphanedEgress(t, h, lifetime)
	if !doneWithin(e, 250*time.Millisecond) {
		t.Fatal("the end did not count its orphan lifetime from when its Edge lost its Links")
	}
}

// A shorter lifetime set while an end waits, as on a shorter failover time,
// ends the wait that long after the path was lost; a longer one extends it.
func TestOrphanLifetimeChangesWhileWaiting(t *testing.T) {
	e, _ := orphanedEgress(t, newAbortTestHop(false), time.Hour)
	time.Sleep(100 * time.Millisecond)
	e.SetOrphanLifetime(300 * time.Millisecond)
	if doneWithin(e, 100*time.Millisecond) {
		t.Fatal("the end gave up before its new lifetime")
	}
	if !doneWithin(e, 300*time.Millisecond) {
		t.Fatal("the end kept waiting its old lifetime")
	}

	e, _ = orphanedEgress(t, newAbortTestHop(false), 200*time.Millisecond)
	e.SetOrphanLifetime(time.Hour)
	if doneWithin(e, 500*time.Millisecond) {
		t.Fatal("the end gave up on its old, shorter lifetime")
	}
}

// An egress takes its ingress's word that the session is gone at once,
// releasing what it kept, and resets the connection.
func TestEgressGoneEndsAtOnce(t *testing.T) {
	e, counters := orphanedEgress(t, newAbortTestHop(false), time.Hour)
	e.keep.Add([]byte("unacknowledged"), nil, 0)
	e.Gone(false)
	if !doneWithin(e, time.Second) {
		t.Fatal("the egress waited for a chain its ingress said would not come")
	}
	if e.Clean() {
		t.Fatal("a session gone at its ingress before both ends were delivered ended cleanly")
	}
	if got := counters.Gone.Load(); got != 1 {
		t.Fatalf("gone counter = %d, want 1", got)
	}
	if got := counters.Retained(); got != 0 {
		t.Fatalf("retained bytes = %d, want 0", got)
	}
}

// An egress whose directions both ended ends cleanly when its ingress ended
// the session cleanly.
func TestEgressGoneCleanAfterBothDirectionsEnded(t *testing.T) {
	e, _ := orphanedEgress(t, newAbortTestHop(false), time.Hour)
	e.mu.Lock()
	e.eof, e.ended = true, true
	e.mu.Unlock()
	e.Gone(true)
	if !doneWithin(e, time.Second) {
		t.Fatal("the egress waited for a chain its ingress said would not come")
	}
	if !e.Clean() {
		t.Fatal("a session both ends delivered did not end cleanly")
	}
}

// A clean ending at the ingress still resets an egress that has bytes the far
// end did not end on.
func TestEgressGoneCleanResetsAnUnendedEgress(t *testing.T) {
	e, _ := orphanedEgress(t, newAbortTestHop(false), time.Hour)
	e.Gone(true)
	if !doneWithin(e, time.Second) {
		t.Fatal("the egress waited for a chain its ingress said would not come")
	}
	if e.Clean() {
		t.Fatal("an egress whose directions had not ended ended cleanly")
	}
}

// Gone is the egress's: an ingress keeps building chains.
func TestIngressIgnoresGone(t *testing.T) {
	e, err := StartIngress(t.Context(), func(context.Context, uint32, uint64, uint64) (hop.Hop, uint64, error) {
		return newAbortTestHop(false), 0, nil
	}, &Counters{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Abort()
	e.Gone(false)
	if doneWithin(e, 100*time.Millisecond) {
		t.Fatal("an ingress ended on an answer meant for an egress")
	}
}

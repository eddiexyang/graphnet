package edge

import (
	"context"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
)

// Streams wait for their Edge to regain a Link for the path loss lifetime of
// the Edge's Network, five Link timeouts, and see a new failover time at once.
func TestMuxStreamsWaitThePathLossLifetime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	g := &Edge{ctx: ctx}
	g.policy.Store(&policy{failover: 2 * time.Second}) // waits 5 s
	m := newMux(g, true, nil)
	m.mu.Lock()
	s := m.newStreamLocked(m.next)
	m.mu.Unlock()
	failed := func() bool {
		select {
		case <-s.Done():
			return true
		default:
			return false
		}
	}
	lost := func(ago time.Duration) {
		m.mu.Lock()
		m.current, m.lostSince = nil, time.Now().Add(-ago)
		m.mu.Unlock()
		m.maintain()
	}

	lost(4900 * time.Millisecond)
	if failed() {
		t.Fatal("a stream failed before its Edge was without a Link for five Link timeouts")
	}
	if got := s.PathLostSince(); got.IsZero() {
		t.Fatal("a stream on an Edge without a Link reports no path loss")
	}

	// A longer failover time, 4 s, makes the streams wait 10 s.
	g.policy.Store(&policy{failover: 4 * time.Second})
	lost(9900 * time.Millisecond)
	if failed() {
		t.Fatal("a stream failed before the new failover time's five Link timeouts")
	}
	lost(10100 * time.Millisecond)
	if !failed() {
		t.Fatal("a stream outlived five Link timeouts without a Link on its Edge")
	}
}

// A held Link that closes leaves its Edge without a path since the Link
// failed, not since it closed: streams wait from the first.
func TestMuxPathLossCountsFromTheFailureBeforeAClose(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := newMux(&Edge{ctx: ctx}, true, nil)
	held := &link.Link{}
	failed := time.Now().Add(-3 * time.Second)
	m.mu.Lock()
	m.current, m.lostSince = held, failed
	s := m.newStreamLocked(m.next)
	m.mu.Unlock()
	m.linkDone(held)
	if got := s.PathLostSince(); !got.Equal(failed) {
		t.Fatalf("path lost since %v after the held Link closed, want %v, when it failed", got, failed)
	}
}

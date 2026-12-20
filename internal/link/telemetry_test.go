package link

import (
	"context"
	"testing"
	"time"
)

func TestTelemetryProbeWindow(t *testing.T) {
	now := time.Now()
	l := &Link{ctx: context.Background(), options: (Options{}).defaults(), pathAcknowledged: true, control: make(chan []byte, 2), pending: map[uint64]time.Time{}}
	l.loggedActive.Store(true)
	l.heartbeat(now)
	l.loggedActive.Store(false)
	l.completeProbe(1, now.Add(time.Second), true)
	l.heartbeat(now.Add(2 * time.Second))
	l.completeProbe(2, now.Add(2*time.Second+time.Millisecond), false)
	if l.probes[1].Timeout != 1 || l.probes[1].Pending != 0 || l.probes[0].Success != 1 || l.probes[0].Buckets[0] != 1 {
		t.Fatal(l.probes)
	}
	l.pruneOutcomes(now.Add(121 * time.Second))
	if len(l.recent) != 1 || l.recent[0].timeout {
		t.Fatal(l.recent)
	}
}

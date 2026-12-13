package link

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

type selectionTestChannel struct {
	Channel
	id      string
	created time.Time
}

func (c selectionTestChannel) ID() string                 { return c.id }
func (c selectionTestChannel) Created() time.Time         { return c.created }
func (c selectionTestChannel) RemoteAddr() net.Addr       { return &net.UDPAddr{} }
func (c selectionTestChannel) LocalAddr() net.Addr        { return nil }
func (c selectionTestChannel) ReceiveWindow() (int, bool) { return 0, false }
func (c selectionTestChannel) RenewalDue(after time.Duration) bool {
	return time.Since(c.created) >= after
}

func TestBusyPathSelection(t *testing.T) {
	for _, tc := range []struct {
		name                           string
		rtt, currentRTT                time.Duration
		sinceSwitch                    time.Duration
		rx, tx                         uint64
		failed, preferred, replacement bool
		want                           string
	}{
		// A healthy path is never left for a lower RTT, busy or idle.
		{name: "busy small improvement", rtt: 91 * time.Millisecond, tx: 1, want: "current"},
		{name: "receive only", rtt: 91 * time.Millisecond, rx: 1, want: "current"},
		{name: "idle", rtt: 99 * time.Millisecond, want: "current"},
		{name: "200 ms against 80 ms", currentRTT: 200 * time.Millisecond, rtt: 80 * time.Millisecond, tx: 1, want: "current"},
		{name: "fast path jitter", currentRTT: 5 * time.Millisecond, rtt: 4 * time.Millisecond, want: "current"},
		{name: "just switched and failed", rtt: 110 * time.Millisecond, sinceSwitch: time.Second, failed: true, want: "candidate"},
		{name: "failed active", rtt: 110 * time.Millisecond, tx: 1, failed: true, want: "candidate"},
		{name: "explicit preference", rtt: 110 * time.Millisecond, tx: 1, preferred: true, want: "candidate"},
		{name: "session replacement", rtt: 110 * time.Millisecond, tx: 1, replacement: true, want: "candidate"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := time.Now()
			makeLink := func(id string, rtt time.Duration) *Link {
				return &Link{channel: selectionTestChannel{id: id, created: now}, ctx: context.Background(), options: (Options{}).defaults(), info: Info{CandidateID: id}, lastPong: now, rtt: rtt, control: make(chan []byte, 8)}
			}
			if tc.currentRTT == 0 {
				tc.currentRTT = 100 * time.Millisecond
			}
			if tc.sinceSwitch == 0 {
				tc.sinceSwitch = time.Hour
			}
			current, candidate := makeLink("current", tc.currentRTT), makeLink("candidate", tc.rtt)
			current.rx.Store(tc.rx)
			current.tx.Store(tc.tx)
			if tc.failed {
				current.lastPong = time.Time{}
			}
			e := NewSelector(model.ID("a"), model.ID("b"), "")
			e.Add(current)
			e.Add(candidate)
			e.activateLocked(current, now.Add(-tc.sinceSwitch))
			e.selection.target = "current"
			e.selection.confirmed = true
			if tc.preferred {
				e.SetPreferred("candidate")
			}
			if tc.replacement {
				e.Replace("current", "candidate")
			}
			e.advanceLocked(now)
			if e.selection.target != tc.want {
				t.Fatalf("selected %s, want %s", e.selection.target, tc.want)
			}
		})
	}
}

// A Link whose RTT is not measured yet, an accepted Link before its own first
// probe is answered, is chosen only when no measured Link is healthy.
func TestFirstSelectionSkipsUnmeasuredRTT(t *testing.T) {
	now := time.Now()
	makeLink := func(id string, rtt time.Duration) *Link {
		return &Link{channel: selectionTestChannel{id: id, created: now}, ctx: context.Background(), options: (Options{}).defaults(), info: Info{CandidateID: id}, lastPong: now, rtt: rtt, control: make(chan []byte, 8)}
	}
	e := newSelector("")
	e.Add(makeLink("a-unmeasured", 0))
	e.Add(makeLink("b-measured", 100*time.Millisecond))
	if best := e.bestLocked(now); best == nil || best.ID() != "b-measured" {
		t.Fatalf("selected %v, want the measured Link", best)
	}
	e = newSelector("")
	e.Add(makeLink("a-unmeasured", 0))
	e.Add(makeLink("b-unmeasured", 0))
	if best := e.bestLocked(now); best == nil || best.ID() != "a-unmeasured" {
		t.Fatalf("selected %v with nothing measured", best)
	}
	if fasterRTT(0, 5) || !fasterRTT(5, 0) || !fasterRTT(4, 5) || fasterRTT(5, 4) {
		t.Fatal("fasterRTT order")
	}
}

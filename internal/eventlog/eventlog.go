package eventlog

import (
	"slices"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// Size is how many events a Log keeps.
const Size = model.MaxReportedEvents

// Log is a ring of numbered events. A nil Log records nothing.
type Log struct {
	counts [len(model.EventKinds)]uint64
	// loops counts model.EventRoutingLoop, which model.EventKinds does not
	// list.
	loops  uint64
	down   [len(model.DownReasons)]uint64
	mu     sync.Mutex
	events []model.AgentEvent
	next   int
	seq    uint64
	now    func() time.Time
}

func New() *Log { return &Log{now: time.Now} }

// Add records e, numbering it and stamping its time.
func (l *Log) Add(e model.AgentEvent) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if e.Kind == model.EventRoutingLoop {
		l.loops++
	} else {
		kind := slices.Index(model.EventKinds[:], e.Kind)
		if kind < 0 {
			kind = len(l.counts) - 1
		}
		l.counts[kind]++
	}
	if e.Kind == model.EventLinkDown {
		reason := slices.Index(model.DownReasons[:], e.Reason)
		if reason < 0 {
			reason = len(l.down) - 1
		}
		l.down[reason]++
	}
	l.seq++
	e.Seq, e.At = l.seq, l.now()
	if len(l.events) < Size {
		l.events = append(l.events, e)
		return
	}
	l.events[l.next] = e
	l.next = (l.next + 1) % Size
}

// Since returns the kept events numbered after seq, oldest first.
func (l *Log) Since(seq uint64) []model.AgentEvent {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	var out []model.AgentEvent
	for i := range l.events {
		e := l.events[(l.next+i)%len(l.events)]
		if e.Seq > seq {
			out = append(out, e)
		}
	}
	return out
}

// Totals are the counts of every kind since the Log began: events by
// model.EventKinds, loops of model.EventRoutingLoop, and down of link_down
// by model.DownReasons.
func (l *Log) Totals() (events map[string]uint64, loops uint64, down [len(model.DownReasons)]uint64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	events = make(map[string]uint64, len(model.EventKinds))
	for i, k := range model.EventKinds {
		events[k] = l.counts[i]
	}
	return events, l.loops, l.down
}

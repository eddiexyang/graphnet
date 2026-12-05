// Package eventlog keeps an Agent's recent events for its reports: Link
// transitions, MTU errors, handshake failures and route changes.
package eventlog

import (
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// Size is how many events a Log keeps.
const Size = model.MaxReportedEvents

// Log is a ring of numbered events. A nil Log records nothing.
type Log struct {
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

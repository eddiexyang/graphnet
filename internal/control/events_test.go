package control

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// The controller keeps each event once: an Agent sending its events again
// on a new connection adds nothing, a restarted Agent numbering from 1 again
// adds its new ones, and only the latest model.MaxRetainedEvents stay.
func TestRetainEvents(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	events := func(from, to uint64, at time.Time) []model.AgentEvent {
		var out []model.AgentEvent
		for seq := from; seq <= to; seq++ {
			out = append(out, model.AgentEvent{Seq: seq, At: at.Add(time.Duration(seq) * time.Millisecond), Kind: model.EventLinkUp})
		}
		return out
	}
	kept := retainEvents(nil, events(1, 5, start))
	if kept = retainEvents(kept, events(1, 7, start)); len(kept) != 7 || kept[6].Seq != 7 {
		t.Fatalf("a resend: %d events", len(kept))
	}
	restarted := start.Add(time.Hour)
	if kept = retainEvents(kept, events(1, 3, restarted)); len(kept) != 10 || kept[9].Seq != 3 || !kept[9].At.After(kept[6].At) {
		t.Fatalf("a restart: %d events", len(kept))
	}
	kept = retainEvents(kept, events(4, 4+model.MaxRetainedEvents, restarted))
	if len(kept) != model.MaxRetainedEvents || kept[len(kept)-1].Seq != 4+model.MaxRetainedEvents {
		t.Fatalf("kept %d events", len(kept))
	}
}

package eventlog

import (
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
)

func TestLogKeepsTheLatestInOrder(t *testing.T) {
	l := New()
	for range Size + 10 {
		l.Add(model.AgentEvent{Kind: model.EventLinkUp})
	}
	all := l.Since(0)
	if len(all) != Size || all[0].Seq != 11 || all[len(all)-1].Seq != Size+10 {
		t.Fatalf("kept %d events from %d to %d", len(all), all[0].Seq, all[len(all)-1].Seq)
	}
	for i := 1; i < len(all); i++ {
		if all[i].Seq != all[i-1].Seq+1 {
			t.Fatal("events out of order")
		}
	}
	if got := l.Since(Size + 8); len(got) != 2 || got[0].Seq != Size+9 {
		t.Fatalf("since: %v", got)
	}
	var none *Log
	none.Add(model.AgentEvent{})
	if none.Since(0) != nil {
		t.Fatal("a nil Log returned events")
	}
}

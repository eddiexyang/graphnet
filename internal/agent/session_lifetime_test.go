package agent

import (
	"context"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
)

// withFailover is state with every network's failover time set to ms, its
// networks copied so state itself is left as it was.
func withFailover(state model.State, ms uint32) model.State {
	state.Revision++
	state.Networks = slices.Clone(state.Networks)
	for i := range state.Networks {
		state.Networks[i].FailoverTime = ms
	}
	return state
}

// sessionEnds returns the ingress and egress ends an Agent holds.
func sessionEnds(r *DataPlane) []*streamproxy.End {
	r.sessions.mu.Lock()
	defer r.sessions.mu.Unlock()
	var ends []*streamproxy.End
	for _, s := range r.sessions.ingress {
		if s.end != nil {
			ends = append(ends, s.end)
		}
	}
	for _, s := range r.sessions.egress {
		if s.end != nil {
			ends = append(ends, s.end)
		}
	}
	return ends
}

// A failover time applied while a session starts, before its ends are
// published where a configuration change retimes them, still reaches both
// ends: a session started under 12 s while the failover time became 2 s
// waits 5 s, not 30 s, for a chain.
func TestSessionStartingDuringAFailoverChangeTakesTheNewLifetime(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2, func(s *model.State) {
		s.Networks[0].FailoverTime = 12000
	})
	next := withFailover(state, 2000)
	var once sync.Once
	var applyErr error
	testSessionPublishing = func() {
		once.Do(func() {
			for i, agent := range agents {
				snapshot, err := routing.Compile(next, next.Agents[i].ID)
				if err == nil {
					err = agent.Apply(context.Background(), snapshot)
				}
				if err != nil {
					applyErr = err
				}
			}
		})
	}
	t.Cleanup(func() { testSessionPublishing = nil })
	orphanSession(t, devices, state, 8098)
	if applyErr != nil {
		t.Fatal(applyErr)
	}
	want := model.PathLossLifetime(2 * time.Second)
	for _, i := range []int{0, 2} { // the ingress and the egress
		agent := agents[i]
		ends := sessionEnds(agent)
		if len(ends) == 0 {
			t.Fatalf("Agent %d holds no session end", i)
		}
		for _, end := range ends {
			if got := end.OrphanLifetime(); got != want {
				t.Errorf("a session end of Agent %d waits %v for a chain, want %v", i, got, want)
			}
		}
	}
}

// lifetimeRecorder records the lifetimes it is given; the first time, it
// runs between, as a configuration applied at that moment would.
type lifetimeRecorder struct {
	set     []time.Duration
	between func()
}

func (r *lifetimeRecorder) SetOrphanLifetime(d time.Duration) {
	r.set = append(r.set, d)
	if f := r.between; f != nil {
		r.between = nil
		f()
	}
}

// A configuration applied after a session end read the one in force, and
// before it took its lifetime, gives the end the newer lifetime in the end.
func TestOrphanLifetimeTakesAConfigurationAppliedWhileSetting(t *testing.T) {
	agents, _, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2, func(s *model.State) {
		s.Networks[0].FailoverTime = 12000
	})
	next := withFailover(state, 2000)
	snapshot, err := routing.Compile(next, next.Agents[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	end := &lifetimeRecorder{between: func() {
		if err := agents[0].Apply(context.Background(), snapshot); err != nil {
			t.Error(err)
		}
	}}
	agents[0].setOrphanLifetime(end, state.Networks[0].ID)
	want := model.PathLossLifetime(2 * time.Second)
	if len(end.set) == 0 || end.set[len(end.set)-1] != want {
		t.Fatalf("the end took lifetimes %v, want %v last", end.set, want)
	}
}

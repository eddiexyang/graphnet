package linkstate

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

const clientNet = model.ID("n")

// The tests use a 2 s failover time: Links fail after 1 s without arrivals
// and heartbeat every third of that.
var simTiming = ClientTimingFor(2 * time.Second)

const (
	microStep = 10 * time.Millisecond
	simTick   = 100 * time.Millisecond // the engine polls local state
)

// simEdge receives a heartbeat every heartbeat interval, at its own phase,
// while its path works.
type simEdge struct {
	receiving bool
	nextBeat  time.Time
	last      time.Time
	drop      int // heartbeats to lose
}

// clientSim drives a ClientDamper as a client's engine does, from Links
// that fail a detection time after their last arrival.
type clientSim struct {
	t       *testing.T
	d       *ClientDamper
	now     time.Time
	edges   map[model.ID]*simEdge
	sampled time.Time
	out     map[model.ID]bool
	damped  int
}

func newClientSim(t *testing.T, edges ...model.ID) *clientSim {
	s := &clientSim{t: t, now: time.Unix(1000, 0), edges: map[model.ID]*simEdge{}}
	s.d = NewClientDamper(func(e model.AgentEvent) {
		if e.Kind == model.EventEdgeDamped {
			s.damped++
		}
	})
	for i, id := range edges {
		// Phases spread over a heartbeat interval.
		phase := time.Duration(i) * simTiming.Heartbeat / time.Duration(len(edges))
		s.edges[id] = &simEdge{receiving: true, nextBeat: s.now.Add(phase), last: s.now}
	}
	s.sample()
	return s
}

// phase sets when edge's next heartbeat arrives, relative to now.
func (s *clientSim) phase(edge model.ID, after time.Duration) {
	s.edges[edge].nextBeat = s.now.Add(after)
}

func (s *clientSim) healthy(e *simEdge) bool {
	return s.now.Sub(e.last) < simTiming.Detect
}

func (s *clientSim) sample() {
	observed := map[model.ID]EdgeObservation{}
	for id, e := range s.edges {
		observed[id] = EdgeObservation{Healthy: s.healthy(e), Received: e.last}
	}
	s.out = s.d.Filter(map[model.ID]map[model.ID]EdgeObservation{clientNet: observed}, map[model.ID]ClientTiming{clientNet: simTiming}, s.now)[clientNet]
	s.sampled = s.now
}

// run advances time by d, delivering heartbeats and sampling every tick.
func (s *clientSim) run(d time.Duration) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(microStep)
		for _, e := range s.edges {
			for !e.nextBeat.After(s.now) {
				switch {
				case !e.receiving:
				case e.drop > 0:
					e.drop--
				default:
					e.last = e.nextBeat
				}
				e.nextBeat = e.nextBeat.Add(simTiming.Heartbeat)
			}
		}
		if s.now.Sub(s.sampled) >= simTick {
			s.sample()
		}
	}
}

func (s *clientSim) receive(edge model.ID, on bool) { s.edges[edge].receiving = on }

// silence stops edge receiving for d.
func (s *clientSim) silence(edge model.ID, d time.Duration) {
	s.receive(edge, false)
	s.run(d)
	s.receive(edge, true)
	s.run(simTiming.Heartbeat + simTick) // the next heartbeat arrives
}

func (s *clientSim) expect(edge model.ID, state ClientEdgeState) {
	s.t.Helper()
	if got := s.d.State(clientNet, edge); got != state {
		s.t.Fatalf("%s: state %s, want %s", edge, got, state)
	}
	if up := s.out[edge]; up != (state == ClientEdgeHealthy) {
		s.t.Fatalf("%s: reported up %v in state %s", edge, up, state)
	}
}

func (s *clientSim) events(edge model.ID) int {
	s.t.Helper()
	if e := s.d.edges[dampKey{clientNet, edge}]; e != nil {
		return len(e.events)
	}
	return 0
}

func (s *clientSim) expectEvents(edge model.ID, want int) {
	s.t.Helper()
	if got := s.events(edge); got != want {
		s.t.Fatalf("%s: %d events, want %d", edge, got, want)
	}
}

// A failed edge is dropped once its Link fails; one event alone damps
// nothing, so the client returns to it as soon as it is back.
func TestClientDampingFailsOverAtOnce(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.receive("a", false)
	s.run(simTiming.Detect + simTick)
	s.expect("a", ClientEdgeDown)
	s.expect("b", ClientEdgeHealthy)
	s.run(5 * time.Second)
	s.receive("a", true)
	s.run(simTiming.Heartbeat + simTick)
	s.expectEvents("a", 1)
	s.expect("a", ClientEdgeHealthy)
}

// An edge silent for 1.5 s while the other receives: its Link failed and
// its exclusive silence, counted from its last arrival, reached the
// detection time. That is an event.
func TestClientDampingSilenceShorterThanTheFailoverTime(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 1500*time.Millisecond)
	s.expectEvents("a", 1)
	// A silence too short to fail the Link is nothing.
	s.silence("a", 600*time.Millisecond)
	s.expectEvents("a", 1)
	s.expect("a", ClientEdgeHealthy)
}

// Two exclusive outages within the window damp the edge; it is a fallback
// until its Link stays healthy for the hold, then healthy again.
func TestClientDampingDampsARepeatedlyFailingEdge(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 2*time.Second)
	s.run(time.Minute)
	s.silence("a", 2*time.Second)
	s.expect("a", ClientEdgeDamped)
	s.expect("b", ClientEdgeHealthy)
	if s.damped != 1 {
		t.Fatalf("damped events = %d", s.damped)
	}
	s.run(dampHold - time.Second)
	s.expect("a", ClientEdgeDamped)
	s.run(time.Second)
	s.expect("a", ClientEdgeHealthy)
}

// The hold grows with the events in the window: 30 s, 1, 2, 4 minutes, and
// at 4 minutes a further event holds for 4 minutes again.
func TestClientDampingHoldSteps(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 2*time.Second)
	for _, want := range []time.Duration{dampHold, time.Minute, 2 * time.Minute, 4 * time.Minute, 4 * time.Minute} {
		s.run(time.Second)
		s.silence("a", 2*time.Second)
		e := s.d.edges[dampKey{clientNet, "a"}]
		if e.hold != want || !e.damped {
			t.Fatalf("after %d events: hold %v damped %v, want %v", len(e.events), e.hold, e.damped, want)
		}
	}
	// Released after holding for 4 minutes: the events slide out of the
	// window and the next outage is a lone event again.
	s.run(4 * time.Minute)
	s.expect("a", ClientEdgeHealthy)
	s.run(clientWindow)
	s.silence("a", 2*time.Second)
	s.expect("a", ClientEdgeHealthy)
}

// A failure while damped that is no event, the client's own network
// failing, restarts the hold at the same step.
func TestClientDampingLocalOutageWhileDampedRestartsHold(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 2*time.Second)
	s.silence("a", 2*time.Second)
	s.expect("a", ClientEdgeDamped)
	s.run(20 * time.Second)
	s.receive("a", false)
	s.receive("b", false)
	s.run(2 * time.Second)
	s.receive("a", true)
	s.receive("b", true)
	s.run(simTiming.Heartbeat + simTick)
	s.expectEvents("a", 2)
	s.run(dampHold - time.Second)
	s.expect("a", ClientEdgeDamped)
	s.run(time.Second)
	s.expect("a", ClientEdgeHealthy)
}

// The client's own network fails: every edge falls silent at once, their
// last arrivals up to a heartbeat interval apart. Neither is blamed,
// however often it happens, whichever times out first.
func TestClientDampingLocalOutageBlamesNoEdge(t *testing.T) {
	s := newClientSim(t, "a", "b")
	for i := range 10 {
		first, second := model.ID("a"), model.ID("b")
		if i%2 == 1 {
			first, second = second, first
		}
		// first's last heartbeat arrives a whole interval before second's.
		s.phase(second, simTick)
		s.phase(first, simTick+simTiming.Heartbeat-microStep)
		s.run(simTick + simTiming.Heartbeat/2)
		s.receive("a", false)
		s.receive("b", false)
		s.run(time.Duration(1+i) * time.Second)
		s.receive("a", true)
		s.receive("b", true)
		s.run(10 * time.Second)
	}
	s.expectEvents("a", 0)
	s.expectEvents("b", 0)
	s.expect("a", ClientEdgeHealthy)
	s.expect("b", ClientEdgeHealthy)
}

// A local outage just long enough for one edge to time out, not the other,
// is not that edge's fault.
func TestClientDampingOutageOnlyOneEdgeNoticed(t *testing.T) {
	s := newClientSim(t, "a", "b")
	for range 5 {
		s.phase("b", simTick)
		s.phase("a", simTick+simTiming.Heartbeat-microStep)
		s.run(simTick + simTiming.Heartbeat/2)
		s.receive("a", false)
		s.receive("b", false)
		s.run(900 * time.Millisecond)
		s.receive("a", true)
		s.receive("b", true)
		s.run(10 * time.Second)
	}
	s.expectEvents("a", 0)
	s.expect("a", ClientEdgeHealthy)
}

// An edge silent for long is at fault even if the other loses a heartbeat
// meanwhile.
func TestClientDampingOtherEdgeLosesAPacket(t *testing.T) {
	s := newClientSim(t, "a", "b")
	for range 2 {
		s.receive("a", false)
		s.run(3 * time.Second)
		s.edges["b"].drop = 1
		s.run(7 * time.Second)
		s.receive("a", true)
		s.run(time.Second)
	}
	s.expect("a", ClientEdgeDamped)
	s.expect("b", ClientEdgeHealthy)
}

// Losing a heartbeat a minute never fails a Link, and so never counts: a
// damped edge with that loss is released, and the loss on the other edge
// does not shield an edge at fault.
func TestClientDampingOccasionalLoss(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 2*time.Second)
	s.silence("a", 2*time.Second)
	s.expect("a", ClientEdgeDamped)
	for range 10 {
		s.edges["a"].drop = 1
		s.run(time.Minute)
	}
	s.expect("a", ClientEdgeHealthy)
	s.expectEvents("a", 0)
}

// A process suspended for an hour saw nothing meanwhile: edges coming back
// a little apart on resume are not blamed, while one still silent once the
// other receives is.
func TestClientDampingSuspendedProcess(t *testing.T) {
	s := newClientSim(t, "a", "b")
	for range 3 {
		s.receive("a", false)
		s.receive("b", false)
		s.now = s.now.Add(time.Hour)
		for _, e := range s.edges {
			e.nextBeat = s.now
		}
		s.sample()
		s.receive("b", true)
		s.run(300 * time.Millisecond)
		s.receive("a", true)
		s.run(time.Second)
	}
	s.expectEvents("a", 0)
	s.expectEvents("b", 0)

	s.receive("a", false)
	s.receive("b", false)
	s.now = s.now.Add(time.Hour)
	for _, e := range s.edges {
		e.nextBeat = s.now
	}
	s.receive("b", true)
	s.run(2 * time.Second)
	s.receive("a", true)
	s.run(time.Second)
	s.expectEvents("a", 1)
}

// With three edges, a silence is exclusive while any other edge receives.
func TestClientDampingThreeEdges(t *testing.T) {
	s := newClientSim(t, "a", "b", "c")
	s.receive("b", false)
	s.silence("a", 3*time.Second)
	s.silence("a", 3*time.Second)
	s.receive("b", true)
	s.run(time.Second)
	s.expect("a", ClientEdgeDamped)
	s.expect("c", ClientEdgeHealthy)
}

// A client with one edge in a network has nothing to prefer.
func TestClientDampingSingleEdge(t *testing.T) {
	s := newClientSim(t, "a")
	for range 5 {
		s.silence("a", 3*time.Second)
	}
	s.expect("a", ClientEdgeHealthy)
}

// Chained failures over edges of weights 10, 100 and 1000: the client fails
// over each time and is back on the best edge once it returns.
func TestClientDampingChainedFailures(t *testing.T) {
	s := newClientSim(t, "w10", "w100", "w1000")
	s.receive("w10", false)
	s.run(3 * time.Second)
	s.receive("w100", false)
	s.run(3 * time.Second)
	s.expect("w10", ClientEdgeDown)
	s.expect("w100", ClientEdgeDown)
	s.expect("w1000", ClientEdgeHealthy)
	s.receive("w10", true)
	s.receive("w100", true)
	s.run(time.Second)
	s.expect("w10", ClientEdgeHealthy)
	s.expect("w100", ClientEdgeHealthy)
}

// An edge never healthy since the process started is no event: the client
// knows nothing of it yet.
func TestClientDampingEdgeNeverUp(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.d = NewClientDamper(nil)
	s.edges["a"].last = time.Time{}
	s.receive("a", false)
	s.run(10 * time.Second)
	s.expectEvents("a", 0)
}

// An edge the configuration drops and takes back starts afresh.
func TestClientDampingForgetsDroppedEdges(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 2*time.Second)
	s.silence("a", 2*time.Second)
	s.expect("a", ClientEdgeDamped)
	a := s.edges["a"]
	delete(s.edges, "a")
	s.sample()
	s.edges["a"] = a
	s.sample()
	s.expect("a", ClientEdgeHealthy)
}

func TestCovered(t *testing.T) {
	at := func(ms int) time.Time { return time.Unix(0, 0).Add(time.Duration(ms) * time.Millisecond) }
	in := [][2]time.Time{{at(50), at(150)}, {at(100), at(200)}, {at(300), at(400)}, {at(0), at(10)}}
	if got := covered(at(20), at(350), in); got != 200*time.Millisecond {
		t.Fatalf("covered = %v", got)
	}
}

// The worst case of the client's own network failing: an edge's last
// arrival a heartbeat interval and 50 ms of jitter before the other's. Its
// exclusive silence, two intervals and the jitter, stays short of the
// detection time; counting the other edge alive for longer than one
// interval after its arrivals would blame it.
func TestClientDampingLocalOutageWorstSkew(t *testing.T) {
	d := NewClientDamper(nil)
	h, jitter := simTiming.Heartbeat, 50*time.Millisecond
	t0 := time.Unix(1000, 0) // b's last arrival before the outage
	aLast := t0.Add(-h - jitter)
	bArrivals := []time.Time{t0.Add(-3 * h), t0.Add(-2 * h), t0.Add(-h), t0}
	back := t0.Add(5 * time.Second)
	for now := t0.Add(-3 * h); now.Before(back.Add(time.Second)); now = now.Add(simTick) {
		a := EdgeObservation{Received: aLast.Add(-h)}
		if !now.Before(aLast) {
			a.Received = aLast
		}
		var b EdgeObservation
		for _, at := range bArrivals {
			if !now.Before(at) {
				b.Received = at
			}
		}
		if !now.Before(back) {
			a.Received, b.Received = back, back
		}
		a.Healthy = now.Sub(a.Received) < simTiming.Detect
		b.Healthy = now.Sub(b.Received) < simTiming.Detect
		d.Filter(map[model.ID]map[model.ID]EdgeObservation{clientNet: {"a": a, "b": b}}, map[model.ID]ClientTiming{clientNet: simTiming}, now)
	}
	if e := d.edges[dampKey{clientNet, "a"}]; len(e.events) != 0 {
		t.Fatalf("a blamed for a local outage: %d events", len(e.events))
	}
}

func TestClientDampingViews(t *testing.T) {
	s := newClientSim(t, "a", "b")
	s.silence("a", 2*time.Second)
	s.silence("a", 2*time.Second)
	v := s.d.Views(s.now)
	if len(v) != 2 || v[0].Edge != "a" || v[0].State != ClientEdgeDamped || v[0].Events != 2 || v[0].RemainingMS <= 0 || v[0].RemainingMS > dampHold.Milliseconds() {
		t.Fatalf("views = %+v", v)
	}
	if v[1].Edge != "b" || v[1].State != ClientEdgeHealthy || v[1].Events != 0 {
		t.Fatalf("views = %+v", v)
	}
	s.receive("a", false)
	s.run(1500 * time.Millisecond)
	if v := s.d.Views(s.now); v[0].State != ClientEdgeDown || v[0].ExclusiveMS < simTiming.Detect.Milliseconds() {
		t.Fatalf("views of a silent edge = %+v", v)
	}
}

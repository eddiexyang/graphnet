package linkstate

import (
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// A client sees one thing about each of its edges: when anything, a
// heartbeat or traffic, last arrived on it. It fails over as soon as an
// edge's Link fails, but damps only an edge shown to be at fault. An outage
// of the client's own network silences every edge together; whichever edge
// timed out first is not to blame. So a client counts against an edge only
// its exclusive silence: the time since its last arrival during which
// another edge of the same network was demonstrably alive, having received
// within one heartbeat interval.
//
// When the client's network fails, the edges' last arrivals are at most a
// heartbeat interval apart, so an edge's exclusive silence stays below two
// heartbeat intervals, a third short of the detection time. An edge whose
// Link failed and whose exclusive silence reached the detection time is an
// event; anything shorter, such as a lost packet, is no event at all. With
// clientDampMin events within clientWindow the edge is damped: reported as a
// fallback, and up again once its Link has stayed healthy for a hold that
// grows with the events in the window through 30 s, 1, 2 and 4 minutes. A
// client with a single edge in a network has nothing to prefer and damps
// nothing.
const (
	clientWindow  = dampMax
	clientDampMin = 2
)

// ClientEdgeState is a client edge's state.
type ClientEdgeState string

const (
	ClientEdgeHealthy ClientEdgeState = "healthy"
	ClientEdgeDamped  ClientEdgeState = "damped"
	ClientEdgeDown    ClientEdgeState = "down"
)

// EdgeObservation is what a client sees of one edge: whether it has a
// healthy Link, and when anything last arrived on any of its Links.
type EdgeObservation struct {
	Healthy  bool
	Received time.Time
}

// ClientTiming is a network's failure detection time and the heartbeat
// interval within which a working edge receives.
type ClientTiming struct {
	Detect, Heartbeat time.Duration
}

// ClientTimingFor derives a network's timing from its failover time, as
// Links do: they time out after half of it and heartbeat every third of that.
func ClientTimingFor(failover time.Duration) ClientTiming {
	return ClientTiming{Detect: failover / 2, Heartbeat: failover / 6}
}

type clientEdge struct {
	healthy      bool
	seen         bool      // has had a healthy Link
	received     time.Time // latest arrival seen
	prevReceived time.Time // latest arrival as of the previous sample
	sampled      time.Time // previous sample
	healthySince time.Time // zero while not healthy
	silentSince  time.Time // the last arrival this silence follows
	exclusive    time.Duration
	failed       bool // the Link failed during this silence
	counted      bool // this silence was an event
	events       []time.Time
	damped       bool
	hold         time.Duration
}

// ClientDamper decides which of a client's healthy edges it reports up.
type ClientDamper struct {
	mu     sync.Mutex
	edges  map[dampKey]*clientEdge
	record func(model.AgentEvent)
}

// NewClientDamper returns a damper that gives record, when not nil, each
// edge it starts to damp.
func NewClientDamper(record func(model.AgentEvent)) *ClientDamper {
	return &ClientDamper{edges: map[dampKey]*clientEdge{}, record: record}
}

func clientHold(events int) time.Duration {
	return holdFor(events - clientDampMin + 1)
}

// Filter returns the edges to report up, given an observation of every
// configured edge in each network and each network's timing. It forgets the
// edges not observed.
func (d *ClientDamper) Filter(observed map[model.ID]map[model.ID]EdgeObservation, timing map[model.ID]ClientTiming, now time.Time) map[model.ID]map[model.ID]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for key := range d.edges {
		if _, ok := observed[key.network][key.edge]; !ok || len(observed[key.network]) < 2 {
			delete(d.edges, key)
		}
	}
	out := map[model.ID]map[model.ID]bool{}
	for network, edges := range observed {
		up := map[model.ID]bool{}
		out[network] = up
		if len(edges) < 2 {
			for edge, o := range edges {
				if o.Healthy {
					up[edge] = true
				}
			}
			continue
		}
		t, ok := timing[network]
		if !ok || t.Detect <= 0 {
			t = ClientTimingFor(model.DefaultFailoverTime)
		}
		// Arrivals first, so that each edge sees the others' as of now.
		for edge, o := range edges {
			e := d.edges[dampKey{network, edge}]
			if e == nil {
				e = &clientEdge{}
				d.edges[dampKey{network, edge}] = e
			}
			e.prevReceived = e.received
			if o.Received.After(e.received) {
				e.received = o.Received
			}
		}
		for edge, o := range edges {
			key := dampKey{network, edge}
			e := d.edges[key]
			var alive [][2]time.Time
			for other := range edges {
				if other == edge {
					continue
				}
				oe := d.edges[dampKey{network, other}]
				for _, at := range []time.Time{oe.prevReceived, oe.received} {
					if !at.IsZero() {
						alive = append(alive, [2]time.Time{at, at.Add(t.Heartbeat)})
					}
				}
			}
			d.sample(key, e, o.Healthy, alive, t, now)
			if e.healthy && !e.damped {
				up[edge] = true
			}
		}
	}
	return out
}

func (d *ClientDamper) sample(key dampKey, e *clientEdge, healthy bool, alive [][2]time.Time, t ClientTiming, now time.Time) {
	if e.received.After(e.silentSince) {
		// Something arrived: the silence before ended, a new one starts.
		e.silentSince, e.exclusive, e.failed, e.counted = e.received, 0, false, false
	}
	if !e.sampled.IsZero() && e.seen && !e.silentSince.IsZero() {
		from := e.sampled
		if e.silentSince.After(from) {
			from = e.silentSince
		}
		e.exclusive += covered(from, now, alive)
	}
	e.sampled = now
	for len(e.events) > 0 && now.Sub(e.events[0]) >= clientWindow {
		e.events = e.events[1:]
	}
	if !healthy {
		e.healthy, e.healthySince = false, time.Time{}
		if e.seen {
			e.failed = true
		}
		if e.failed && !e.counted && e.exclusive >= t.Detect {
			e.counted = true
			e.events = append(e.events, now)
			if len(e.events) >= clientDampMin {
				e.hold = clientHold(len(e.events))
				if !e.damped {
					e.damped = true
					slog.Info("client edge damped", "network", key.network, "edge", key.edge, "hold", e.hold.String(), "events", len(e.events))
					if d.record != nil {
						d.record(model.AgentEvent{Kind: model.EventEdgeDamped, NetworkID: key.network, EdgeID: key.edge, Reason: e.hold.String()})
					}
				}
			}
		}
		return
	}
	if !e.healthy {
		e.healthy, e.healthySince, e.seen = true, now, true
	}
	if e.damped && now.Sub(e.healthySince) >= e.hold {
		e.damped = false
		slog.Info("client edge released", "network", key.network, "edge", key.edge, "hold", e.hold.String(), "events", len(e.events))
	}
}

// covered is how much of (from, to] the intervals cover.
func covered(from, to time.Time, intervals [][2]time.Time) time.Duration {
	var clipped [][2]time.Time
	for _, in := range intervals {
		start, end := in[0], in[1]
		if start.Before(from) {
			start = from
		}
		if end.After(to) {
			end = to
		}
		if end.After(start) {
			clipped = append(clipped, [2]time.Time{start, end})
		}
	}
	slices.SortFunc(clipped, func(a, b [2]time.Time) int { return a[0].Compare(b[0]) })
	var total time.Duration
	var reach time.Time
	for _, in := range clipped {
		start := in[0]
		if start.Before(reach) {
			start = reach
		}
		if in[1].After(start) {
			total += in[1].Sub(start)
			reach = in[1]
		}
	}
	return total
}

// Held lists the healthy edges the damper reports as fallbacks.
func (d *ClientDamper) Held(now time.Time) []HeldEdge {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []HeldEdge
	for key, e := range d.edges {
		if e.damped && e.healthy {
			out = append(out, HeldEdge{Network: key.network, Edge: key.edge, Failures: len(e.events), RemainingMS: max(0, (e.hold - now.Sub(e.healthySince)).Milliseconds())})
		}
	}
	sortHeld(out)
	return out
}

// Views returns the state of each edge the damper tracks.
func (d *ClientDamper) Views(now time.Time) []ClientEdgeView {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := make([]ClientEdgeView, 0, len(d.edges))
	for key, e := range d.edges {
		v := ClientEdgeView{Network: key.network, Edge: key.edge, State: e.state(), Events: len(e.events)}
		if !e.healthy {
			v.ExclusiveMS = e.exclusive.Milliseconds()
		}
		if v.State == ClientEdgeDamped {
			v.RemainingMS = max(0, (e.hold - now.Sub(e.healthySince)).Milliseconds())
		}
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b ClientEdgeView) int {
		if a.Network != b.Network {
			return compare(a.Network, b.Network)
		}
		return compare(a.Edge, b.Edge)
	})
	return out
}

func (e *clientEdge) state() ClientEdgeState {
	switch {
	case e.healthy && !e.damped:
		return ClientEdgeHealthy
	case e.healthy:
		return ClientEdgeDamped
	}
	return ClientEdgeDown
}

// State returns an edge's state, for tests and the status view.
func (d *ClientDamper) State(network, edge model.ID) ClientEdgeState {
	d.mu.Lock()
	defer d.mu.Unlock()
	if e := d.edges[dampKey{network, edge}]; e != nil {
		return e.state()
	}
	return ClientEdgeHealthy
}

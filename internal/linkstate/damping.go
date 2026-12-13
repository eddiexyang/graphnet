package linkstate

import (
	"log/slog"
	"sort"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// Edge damping keeps a flapping edge out of link-state. An edge that goes
// down is withdrawn at once, but the outage only counts as a failure once it
// lasts its Network's failover time, dampGrace by default; a quicker
// recovery, such as a Link replaced or redialled within a second, is reported
// up again immediately. After a failure the edge must stay up for a hold time
// before it is reported up again. The hold doubles with every further
// failure, including one during the hold, through four steps of 30 s, 1, 2
// and 4 minutes; at 4 minutes a further failure holds it for 4 minutes
// again. Failures are forgotten once the edge has been reported up for
// dampStable. The first up after the Agent starts is not held, so a restart
// does not cost a hold; nor is the first up after the configuration took the
// edge back, since dropping it was no failure.
//
// An Agent damps only its edges to other Agents. It cannot tell an edge to a
// client at fault from the client's own network failing; the client can, and
// damps its edges itself: see ClientDamper.
const (
	dampGrace  = model.DefaultFailoverTime
	dampHold   = 30 * time.Second
	dampMax    = 4 * time.Minute
	dampStable = 4 * time.Minute
)

type dampKey struct{ network, edge model.ID }

type dampEdge struct {
	reported  bool      // currently reported up to link-state
	seen      bool      // reported up at least once since start
	upSince   time.Time // raw up since; zero while raw down
	reportAt  time.Time // when reporting began
	downAt    time.Time // last counted failure
	downSince time.Time // raw down not yet counted as a failure
	resume    bool      // reported up when downSince began
	failures  int
	hold      time.Duration
	announced bool // the current hold has been logged
}

// EdgeDamper decides which edges with a healthy Link an Agent reports up.
type EdgeDamper struct {
	mu     sync.Mutex
	edges  map[dampKey]*dampEdge
	record func(model.AgentEvent)
}

// NewEdgeDamper returns a damper that gives record, when not nil, each edge
// it starts to hold down.
func NewEdgeDamper(record func(model.AgentEvent)) *EdgeDamper {
	return &EdgeDamper{edges: map[dampKey]*dampEdge{}, record: record}
}

func holdFor(failures int) time.Duration {
	hold := dampHold
	for i := 1; i < failures && hold < dampMax; i++ {
		hold *= 2
	}
	return min(hold, dampMax)
}

// Filter returns the edges to report up, given the edges with a healthy
// Link, the edges this Node's configuration has, and each Network's grace
// period, dampGrace when it has none. It forgets the edges not configured.
func (d *EdgeDamper) Filter(raw, configured map[model.ID]map[model.ID]bool, grace map[model.ID]time.Duration, now time.Time) map[model.ID]map[model.ID]bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	for key := range d.edges {
		if !configured[key.network][key.edge] {
			delete(d.edges, key)
		}
	}
	for network, edges := range raw {
		for edge, up := range edges {
			if up && d.edges[dampKey{network, edge}] == nil {
				d.edges[dampKey{network, edge}] = &dampEdge{}
			}
		}
	}
	out := map[model.ID]map[model.ID]bool{}
	for key, e := range d.edges {
		outage := dampGrace
		if g, ok := grace[key.network]; ok {
			outage = g
		}
		if raw[key.network][key.edge] {
			if !e.downSince.IsZero() {
				if now.Sub(e.downSince) >= outage {
					e.fail(e.downSince)
				} else if e.resume {
					e.reported = true // recovered within the grace period
				}
				e.downSince, e.resume = time.Time{}, false
			}
			if e.upSince.IsZero() {
				e.upSince = now
			}
			if !e.reported && (!e.seen || now.Sub(e.upSince) >= e.hold) {
				if e.seen {
					slog.Info("edge released", "network", key.network, "edge", key.edge, "hold", e.hold.String(), "failures", e.failures)
				}
				e.reported, e.seen, e.reportAt, e.announced = true, true, now, false
			}
			if e.reported && e.failures > 0 && now.Sub(e.reportAt) >= dampStable {
				e.failures, e.hold = 0, 0
			}
			if e.reported {
				if out[key.network] == nil {
					out[key.network] = map[model.ID]bool{}
				}
				out[key.network][key.edge] = true
			} else if !e.announced {
				slog.Info("edge held down", "network", key.network, "edge", key.edge, "hold", e.hold.String(), "failures", e.failures)
				if d.record != nil {
					d.record(model.AgentEvent{Kind: model.EventEdgeDamped, NetworkID: key.network, EdgeID: key.edge, Reason: e.hold.String()})
				}
				e.announced = true
			}
			continue
		}
		// Raw down: withdraw at once. It becomes a failure once it lasts
		// the grace period, if the edge was reported up or was being held.
		if e.downSince.IsZero() && (e.reported || !e.upSince.IsZero() && e.seen) {
			e.downSince, e.resume = now, e.reported
		}
		if !e.downSince.IsZero() && now.Sub(e.downSince) >= outage {
			e.fail(e.downSince)
			e.downSince, e.resume = time.Time{}, false
		}
		e.reported, e.upSince = false, time.Time{}
		if e.downSince.IsZero() && (!e.seen || e.failures == 0 || now.Sub(e.downAt) >= dampStable+e.hold) {
			delete(d.edges, key) // forget edges long quiet
		}
	}
	return out
}

func (e *dampEdge) fail(at time.Time) {
	e.failures++
	e.hold = holdFor(e.failures)
	e.downAt, e.announced = at, false
}

// held lists edges with a healthy Link that are not yet reported up.
func (d *EdgeDamper) Held(now time.Time) []HeldEdge {
	d.mu.Lock()
	defer d.mu.Unlock()
	var out []HeldEdge
	for key, e := range d.edges {
		if e.reported || e.upSince.IsZero() {
			continue
		}
		out = append(out, HeldEdge{Network: key.network, Edge: key.edge, Failures: e.failures, RemainingMS: max(0, (e.hold - now.Sub(e.upSince)).Milliseconds())})
	}
	sortHeld(out)
	return out
}

func sortHeld(out []HeldEdge) {
	sort.Slice(out, func(i, j int) bool {
		if out[i].Network != out[j].Network {
			return out[i].Network < out[j].Network
		}
		return out[i].Edge < out[j].Edge
	})
}

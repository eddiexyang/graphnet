package control

import (
	"fmt"
	"maps"
	"math"
	"slices"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// telemetryWarnEvery bounds the warnings of one Agent for one problem with
// its telemetry.
const telemetryWarnEvery = 10 * time.Minute

type telemetryWarning struct {
	agent   model.ID
	problem string
}

// snapshotEdges are the Edges of snapshot by network and Edge ID.
func snapshotEdges(snapshot model.Snapshot) map[[2]model.ID]model.Edge {
	edges := map[[2]model.ID]model.Edge{}
	for _, n := range snapshot.Networks {
		for _, peer := range n.Peers {
			edges[[2]model.ID{n.ID, peer.Edge.ID}] = peer.Edge
		}
	}
	return edges
}

// eventKindsV0214 are the keys of ProcessTelemetry.Events from a v0.2.14
// Agent: model.EventKinds with EventRoutingLoop before "other". Later
// Agents count routing loops in RoutingLoopEvents.
var eventKindsV0214 = func() []string {
	kinds := slices.Clone(model.EventKinds[:])
	return slices.Insert(kinds, len(kinds)-1, model.EventRoutingLoop)
}()

// hasKeys says whether events has exactly the keys kinds.
func hasKeys(events map[string]uint64, kinds []string) bool {
	if len(events) != len(kinds) {
		return false
	}
	for _, kind := range kinds {
		if _, ok := events[kind]; !ok {
			return false
		}
	}
	return true
}

// cleanTelemetry returns t without what does not check out, and why each
// part was dropped: event counters with keys neither of model.EventKinds,
// as Agents send them, nor of eventKindsV0214, and link counters of no Edge
// of edges, repeated, or with inconsistent probe totals. Event counters of
// either layout come back with model.EventKinds and EventRoutingLoop.
func cleanTelemetry(t *model.ProcessTelemetry, edges map[[2]model.ID]model.Edge) (*model.ProcessTelemetry, []string) {
	if t == nil {
		return nil, nil
	}
	c := *t
	var problems []string
	switch {
	case hasKeys(t.Events, model.EventKinds[:]):
		c.Events = maps.Clone(t.Events)
		c.Events[model.EventRoutingLoop] = t.RoutingLoopEvents
	case hasKeys(t.Events, eventKindsV0214):
		c.Events = maps.Clone(t.Events)
	default:
		c.Events = nil
		problems = append(problems, fmt.Sprintf("event counters have %d kinds, neither the %d of v0.2.13 and later nor the %d of v0.2.14", len(t.Events), len(model.EventKinds), len(eventKindsV0214)))
	}
	c.RoutingLoopEvents = 0
	c.Links = nil
	if len(t.Links) > 4096 {
		return &c, append(problems, fmt.Sprintf("%d link counters, more than 4096", len(t.Links)))
	}
	seen := make(map[model.CounterKey]bool)
	for _, v := range t.Links {
		problem := linkCountersProblem(v, edges, seen)
		if problem == "" {
			c.Links = append(c.Links, v)
			seen[v.CounterKey] = true
		} else if !slices.Contains(problems, problem) {
			problems = append(problems, problem)
		}
	}
	return &c, problems
}

// linkCountersProblem says what is wrong with v, if anything, given the
// Edges and the counters before it.
func linkCountersProblem(v model.LinkCounters, edges map[[2]model.ID]model.Edge, seen map[model.CounterKey]bool) string {
	edge, ok := edges[[2]model.ID{v.NetworkID, v.EdgeID}]
	if !ok || !slices.Contains(edge.Transports, v.Transport) || seen[v.CounterKey] {
		return "link counters of an unknown or repeated Edge and transport"
	}
	for _, p := range v.Probes {
		left := p.Sent
		for _, value := range [...]uint64{p.Success, p.Timeout, p.Cancelled, p.Pending} {
			if value > left {
				return "link probe outcomes exceed the probes sent"
			}
			left -= value
		}
		if left != 0 || p.SumSeconds < 0 || math.IsNaN(p.SumSeconds) || math.IsInf(p.SumSeconds, 0) || !slices.IsSorted(p.Buckets[:]) || p.Buckets[len(p.Buckets)-1] > p.Success {
			return "link probe totals are inconsistent"
		}
	}
	return ""
}

// warnTelemetry logs a problem with an Agent's telemetry, once in
// telemetryWarnEvery for the same Agent and problem.
func (s *Server) warnTelemetry(id model.ID, problem string) {
	key, now := telemetryWarning{id, problem}, time.Now()
	s.telemetryWarnMu.Lock()
	if s.telemetryWarned == nil {
		s.telemetryWarned = map[telemetryWarning]time.Time{}
	}
	for k, at := range s.telemetryWarned {
		if now.Sub(at) >= telemetryWarnEvery {
			delete(s.telemetryWarned, k)
		}
	}
	_, recent := s.telemetryWarned[key]
	if !recent {
		s.telemetryWarned[key] = now
	}
	s.telemetryWarnMu.Unlock()
	if !recent {
		s.log.Warn("dropped part of an Agent's telemetry; its control connection stays up", "agent_id", id, "reason", problem)
	}
}

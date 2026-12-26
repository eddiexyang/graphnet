package agent

import (
	"maps"
	"sync"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
)

// Serialize retirement with snapshots. A snapshot sees each link either
// live or settled, including links born and closed between two reports.
type linkRegistry struct {
	mu      sync.Mutex
	live    map[*link.Link]func() model.LinkCounters
	settled map[model.CounterKey]model.LinkCounters
}

func (r *linkRegistry) track(l *link.Link) func() {
	return r.register(l, l.Counters)
}

func (r *linkRegistry) register(l *link.Link, read func() model.LinkCounters) func() {
	r.mu.Lock()
	if r.live == nil {
		r.live = make(map[*link.Link]func() model.LinkCounters)
		r.settled = make(map[model.CounterKey]model.LinkCounters)
	}
	r.live[l] = read
	r.mu.Unlock()
	return func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.live[l] == nil {
			return
		}
		delete(r.live, l)
		c := read()
		for i := range c.Probes {
			p := &c.Probes[i]
			p.Cancelled += p.Pending
			p.Pending = 0
		}
		v := r.settled[c.CounterKey]
		v.Add(c)
		r.settled[c.CounterKey] = v
	}
}

func (r *linkRegistry) snapshot(allowed map[model.CounterKey]bool) []model.LinkCounters {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.settled {
		if !allowed[k] {
			delete(r.settled, k)
		}
	}
	totals := maps.Clone(r.settled)
	for _, read := range r.live {
		c := read()
		if !allowed[c.CounterKey] {
			continue
		}
		v := totals[c.CounterKey]
		v.Add(c)
		totals[c.CounterKey] = v
	}
	out := make([]model.LinkCounters, 0, len(totals))
	for _, v := range totals {
		out = append(out, v)
	}
	return out
}

func (r *DataPlane) Telemetry() *model.ProcessTelemetry {
	state := r.state.Load()
	if state == nil {
		return nil
	}
	allowed := make(map[model.CounterKey]bool)
	for _, n := range state.snapshot.Networks {
		for _, p := range n.Peers {
			for _, tr := range p.Edge.Transports {
				k := model.CounterKey{NetworkID: n.ID, EdgeID: p.Edge.ID, Transport: tr}
				allowed[k] = true
				k.Accepted = true
				allowed[k] = true
			}
		}
	}
	events, loops, down := r.events.Totals()
	return &model.ProcessTelemetry{Links: r.totals.snapshot(allowed), Events: events, RoutingLoopEvents: loops, Down: down}
}

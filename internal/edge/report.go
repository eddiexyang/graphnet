package edge

import (
	"slices"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// observed is what an Edge's report needs beyond its Links' state.
type observed struct {
	since map[string]stateSince
	flaps map[string][]time.Time
}

type stateSince struct {
	state model.LinkState
	at    time.Time
}

// flapped records a candidate's Link going up or down.
func (g *Edge) flapped(candidate string, now time.Time) {
	g.observedMu.Lock()
	defer g.observedMu.Unlock()
	if g.observed.flaps == nil {
		g.observed.flaps = map[string][]time.Time{}
	}
	g.observed.flaps[candidate] = append(recent(g.observed.flaps[candidate], now), now)
}

// recent drops the times before the flap window.
func recent(times []time.Time, now time.Time) []time.Time {
	i := 0
	for i < len(times) && now.Sub(times[i]) > model.FlapWindow {
		i++
	}
	return times[i:]
}

// report is the Edge's Links and dial attempts with the state and reason of
// each, when it entered that state and how often its candidate flapped.
func (g *Edge) report(now time.Time) []model.LinkStatus {
	links := g.selector.Report()
	cfg := g.policy.Load()
	g.mu.Lock()
	draining, retiring := make(map[string]bool, len(g.draining)), make(map[string]bool, len(g.retiring))
	for id := range g.draining {
		draining[id] = true
	}
	for id := range g.retiring {
		retiring[id] = true
	}
	for _, a := range g.attempts {
		if !a.inflight {
			continue
		}
		state := model.LinkDialing
		if a.handshaking.Load() {
			state = model.LinkHandshaking
		}
		links = append(links, model.LinkStatus{NetworkID: cfg.network, EdgeID: cfg.peer.Edge.ID, LinkID: model.AttemptLinkID(a.candidate.ID), CandidateID: a.candidate.ID, Transport: a.candidate.Endpoint.Transport, State: state})
	}
	g.mu.Unlock()
	preferred := g.manager.preferredTransport
	fallback := preferred != "" && slices.Contains(cfg.peer.Edge.Transports, preferred)
	for i := range links {
		l := &links[i]
		switch {
		case l.Active:
			if fallback && l.Transport != preferred {
				l.Reason = model.LinkReason{Code: model.ReasonPreferredTransportFallback, Detail: "no healthy " + string(preferred) + " Link"}
			}
		case draining[l.LinkID]:
			l.State, l.Reason = model.LinkDraining, model.LinkReason{Code: model.ReasonPolicyRevoked, Detail: "the Edge no longer allows its candidate"}
		case retiring[l.LinkID]:
			l.State, l.Reason = model.LinkRetiring, model.LinkReason{Code: model.ReasonDuplicate, Detail: "another Link takes the same path"}
		}
	}
	g.observedMu.Lock()
	defer g.observedMu.Unlock()
	since := make(map[string]stateSince, len(links))
	for i := range links {
		l := &links[i]
		s, ok := g.observed.since[l.LinkID]
		if !ok || s.state != l.State {
			s = stateSince{l.State, now}
		}
		since[l.LinkID], l.Since = s, s.at
		l.Flaps = uint32(len(recent(g.observed.flaps[l.CandidateID], now)))
	}
	g.observed.since = since
	for candidate, times := range g.observed.flaps {
		if times = recent(times, now); len(times) == 0 {
			delete(g.observed.flaps, candidate)
		} else {
			g.observed.flaps[candidate] = times
		}
	}
	return links
}

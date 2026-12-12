package control

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

// Each SSE stream starts with a full snapshot. Subsequent frames include
// desired state only when changed and may reuse telemetry if requested.
type browserEvent struct {
	At       time.Time               `json:"at"`
	Revision uint64                  `json:"revision"`
	State    *model.State            `json:"state,omitempty"`
	Agents   []model.AgentStatus     `json:"agents"`
	Delta    map[model.ID]agentDelta `json:"delta,omitempty"`
}

// Only explicitly marked fields depend on the preceding snapshot. In
// particular, omitting events or routes without a marker clears that field.
type agentDelta struct {
	EventsKeep  int  `json:"events_keep,omitempty"`
	ReuseRoutes bool `json:"reuse_routes,omitempty"`
}

type agentBaseline struct {
	epoch     model.ID
	events    []model.AgentEvent
	routeHash string
}

// reduce is per SSE connection. Reports are immutable once published. Keep
// just the bounded event history and hash, never a second copy of the routes.
func (event *browserEvent) reduce(previous map[model.ID]agentBaseline) map[model.ID]agentBaseline {
	next := make(map[model.ID]agentBaseline, len(event.Agents))
	event.Agents = slices.Clone(event.Agents)
	for i := range event.Agents {
		a := &event.Agents[i]
		if a.ReportEpoch == "" {
			continue
		}
		base := agentBaseline{epoch: a.ReportEpoch, events: a.Events}
		if ls := a.LinkState; ls != nil && len(ls.Routes) != 0 {
			base.routeHash = ls.RouteHash
		}
		next[a.AgentID] = base
		old := previous[a.AgentID]
		if old.epoch != base.epoch {
			continue
		}
		var d agentDelta
		if len(base.events) != 0 {
			// retainEvents evicts from the front. Seq alone can repeat
			// after a restart, so compare the entire overlapping range.
			if start := slices.Index(old.events, base.events[0]); start >= 0 {
				keep := len(old.events) - start
				if keep <= len(base.events) && slices.Equal(old.events[start:], base.events[:keep]) {
					d.EventsKeep = keep
					a.Events = base.events[keep:]
				}
			}
		}
		if base.routeHash != "" && base.routeHash == old.routeHash {
			ls := *a.LinkState
			ls.Routes = nil
			a.LinkState = &ls
			d.ReuseRoutes = true
		}
		if d != (agentDelta{}) {
			if event.Delta == nil {
				event.Delta = make(map[model.ID]agentDelta)
			}
			event.Delta[a.AgentID] = d
		}
	}
	return next
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	bearerAuth := s.auth.validBearer(r)
	var session session
	var key [32]byte
	if bearerAuth {
		key = s.auth.apiToken
	} else {
		var ok bool
		session, ok = s.auth.find(r)
		if !ok {
			fail(w, 401, "authentication required")
			return
		}
		cookie, _ := r.Cookie(cookieName)
		key = tokenHash(cookie.Value)
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		fail(w, 503, "controller shutting down")
		return
	}
	if s.eventCount >= 32 || s.eventClients[key] >= 4 {
		s.mu.Unlock()
		w.Header().Set("Retry-After", "5")
		fail(w, 429, "too many live views")
		return
	}
	s.eventCount++
	s.eventClients[key]++
	s.streamWG.Add(1)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.eventCount--
		s.eventClients[key]--
		if s.eventClients[key] == 0 {
			delete(s.eventClients, key)
		}
		s.mu.Unlock()
		s.streamWG.Done()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	rc := http.NewResponseController(w)
	// Each write has its own deadline; a stalled browser cannot hold server locks
	// or accumulate snapshots. HTTP/2 supports per-stream deadlines as well.
	defer rc.SetWriteDeadline(time.Time{})
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	var expiryC <-chan time.Time
	if !bearerAuth {
		expiry := time.NewTimer(time.Until(session.Expires))
		defer expiry.Stop()
		expiryC = expiry.C
	}
	delta := r.URL.Query().Get("delta") == "1"
	var previous map[model.ID]agentBaseline
	var revision uint64
	first := true
	for {
		if !bearerAuth {
			if _, ok := s.auth.find(r); !ok {
				return
			}
		}
		state, err := s.db.Read()
		if err != nil {
			return
		}
		event := browserEvent{At: time.Now(), Revision: state.Revision, Agents: s.telemetry(state)}
		if first || state.Revision != revision {
			event.State = &state
		}
		if delta {
			previous = event.reduce(previous)
		}
		data, err := json.Marshal(event)
		if err != nil {
			return
		}
		if err := rc.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			return
		}
		if _, err := fmt.Fprintf(w, "event: snapshot\ndata: %s\n\n", data); err != nil {
			return
		}
		if err := rc.Flush(); err != nil {
			return
		}
		first, revision = false, state.Revision
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		case <-expiryC:
			return
		case <-ticker.C:
		}
	}
}

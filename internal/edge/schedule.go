package edge

import (
	"context"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
)

func (g *Edge) schedule() {
	defer g.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		g.selector.Tick()
		g.deduplicate()
		g.retireSessions()
		g.drain()
		g.mux.maintain()
		g.maintainQUICStreams()
		cfg := g.policy.Load()
		candidates := g.candidates(cfg, true)
		if pref := g.manager.preferredTransport; pref != "" && slices.Contains(cfg.peer.Edge.Transports, pref) {
			var prefCands []link.Candidate
			for _, c := range candidates {
				if c.Endpoint.Transport == pref {
					prefCands = append(prefCands, c)
				}
			}
			if len(prefCands) > 0 {
				g.mu.Lock()
				hasHealthyPref := false
				for _, l := range g.links {
					if l.Info().Transport == pref && l.Stats().Healthy {
						hasHealthyPref = true
						break
					}
				}
				prefPending := false
				if !hasHealthyPref {
					for _, c := range prefCands {
						st := g.attempts[c.ID]
						if st == nil || st.inflight || st.delay == 0 {
							prefPending = true
							break
						}
					}
				}
				var retireFallback []*link.Link
				if hasHealthyPref {
					for id, l := range g.links {
						if l.Info().Transport != pref {
							retireFallback = append(retireFallback, l)
							delete(g.links, id)
							delete(g.linkCandidates, id)
							delete(g.linkSetups, id)
							delete(g.draining, id)
							g.selector.Remove(id)
						}
					}
				}
				g.mu.Unlock()
				for _, l := range retireFallback {
					_ = l.Retire()
				}
				if hasHealthyPref || prefPending {
					candidates = prefCands
				}
			}
		}
		valid := map[string]bool{}
		for _, candidate := range candidates {
			valid[candidate.ID] = true
		}
		g.mu.Lock()
		for id, state := range g.attempts {
			if state.candidate.Port != 0 && state.cancel != nil && !g.extensionNeededLocked(id) {
				state.cancel()
			}
			if !valid[id] && !state.inflight {
				delete(g.attempts, id)
			}
		}
		// Visit untried/least-recently-tried extension ports first. A long sweep
		// must not repeatedly revisit its first ports when their cooldown expires.
		slices.SortStableFunc(candidates, func(a, b link.Candidate) int {
			if a.Port == 0 && b.Port == 0 {
				return 0
			}
			if a.Port == 0 {
				return -1
			}
			if b.Port == 0 {
				return 1
			}
			var at, bt time.Time
			if state := g.attempts[a.ID]; state != nil {
				at = state.last
			}
			if state := g.attempts[b.ID]; state != nil {
				bt = state.last
			}
			return at.Compare(bt)
		})
		g.mu.Unlock()
		for _, candidate := range candidates {
			g.mu.Lock()
			if g.ctx.Err() != nil {
				g.mu.Unlock()
				return
			}
			connected := g.candidateConnectedLocked(candidate.ID)
			state := g.attempts[candidate.ID]
			if state == nil {
				state = &attempt{candidate: candidate}
				g.attempts[candidate.ID] = state
			}
			if connected || state.inflight || time.Now().Before(state.next) {
				g.mu.Unlock()
				continue
			}
			extended := candidate.Port != 0
			primaryPunch := !extended && candidate.Method == link.Punch
			slots := g.manager.slots
			timeout := 12 * time.Second
			if primaryPunch {
				if g.manager.punchSlots != nil {
					slots = g.manager.punchSlots
				}
				if candidate.Endpoint.Transport == model.TCP {
					// A punched connection may connect late; keep room for
					// the handshake after it.
					timeout = 16 * time.Second
				}
			}
			if extended {
				if g.extensionStart.IsZero() {
					g.extensionStart = time.Now().Add(5 * time.Second)
				}
				if time.Now().Before(g.extensionStart) || g.extensionInflight >= 2 || !g.extensionNeededLocked(candidate.ID) {
					g.mu.Unlock()
					continue
				}
				slots = g.manager.extensionSlots
				timeout = 4 * time.Second
			}
			select {
			case slots <- struct{}{}:
			default:
				g.mu.Unlock()
				continue
			}
			// The candidate list was built outside the lock. A configuration
			// update may have revoked it before this slot became available.
			if !g.allowsCandidateLocked(g.policy.Load(), candidate) {
				<-slots
				g.mu.Unlock()
				continue
			}
			if extended {
				if !g.manager.allowExtensionAttempt() {
					<-slots
					g.mu.Unlock()
					continue
				}
				g.extensionInflight++
			}
			dialCtx, cancel := context.WithTimeout(g.ctx, timeout)
			state.inflight, state.candidate, state.cancel = true, candidate, cancel
			state.last = time.Now()
			g.wg.Add(1)
			g.mu.Unlock()
			go func() {
				defer cancel()
				defer g.wg.Done()
				defer func() { <-slots }()
				err := g.dial(dialCtx, candidate, &state.handshaking)
				g.mu.Lock()
				defer g.mu.Unlock()
				state.inflight, state.cancel = false, nil
				if extended {
					g.extensionInflight--
				}
				if err == nil {
					state.delay = time.Second
					state.next = time.Time{}
					return
				}
				if extended {
					// Bound repeated attempts after a failed probe.
					state.delay = 2 * time.Minute
					state.next = time.Now().Add(state.delay + time.Duration(rand.Int64N(int64(30*time.Second))))
					return
				}
				maxDelay := 30 * time.Second
				if primaryPunch && !g.hasHealthyLinkLocked() {
					// Keep NAT pinholes warm and overlap dial windows while disconnected.
					maxDelay = 2 * time.Second
				}
				state.delay = min(max(time.Second, state.delay*2), maxDelay)
				state.next = time.Now().Add(state.delay/2 + time.Duration(rand.Int64N(int64(state.delay/2)+1)))
			}()
		}
		select {
		case <-g.ctx.Done():
			return
		case <-g.wake:
		case <-ticker.C:
		}
	}
}

// Retire only older sessions with a healthy replacement for the same candidate,
// after both endpoints have finished selecting their current common Link.
func (g *Edge) retireSessions() {
	g.mu.Lock()
	newest := map[string]*link.Link{}
	for _, l := range g.links {
		candidate := l.Info().CandidateID
		if l.Healthy() && (newest[candidate] == nil || l.Created().After(newest[candidate].Created())) {
			newest[candidate] = l
		}
	}
	retire := []*link.Link{}
	for _, l := range g.links {
		if g.retiring[l.ID()] != nil {
			continue // Let the acknowledged duplicate-retirement protocol finish.
		}
		replacement := newest[l.Info().CandidateID]
		if replacement == nil || !l.RenewalDue() || !l.Created().Before(replacement.Created()) || !g.selector.CanRetire(l.ID()) {
			continue
		}
		oldPath, oldKnown := l.Path()
		newPath, newKnown := replacement.Path()
		if oldKnown && (!newKnown || oldPath == newPath) {
			// On both endpoints, wait for address exchange and coordinated
			// retirement to transfer every alias before dropping this keeper.
			continue
		}
		retire = append(retire, l)
	}
	g.mu.Unlock()
	for _, l := range retire {
		l.Retire()
	}
}

// Called under g.mu. Preserve renewal of an established extended candidate,
// but stop searching other ports as soon as any path on this edge is healthy.
func (g *Edge) extensionNeededLocked(id string) bool {
	healthy := false
	for _, l := range g.links {
		if l.Healthy() {
			if l.Info().CandidateID == id {
				return true
			}
			healthy = true
		}
	}
	return !healthy
}

// Separate from normal dial slots: unavailable ordinary candidates must not
// prevent the extension from running, and scanning must not starve direct dials.
func (m *Manager) allowExtensionAttempt() bool {
	m.extensionMu.Lock()
	defer m.extensionMu.Unlock()
	now := time.Now()
	if now.Before(m.extensionNext) {
		return false
	}
	m.extensionNext = now.Add(500 * time.Millisecond)
	return true
}

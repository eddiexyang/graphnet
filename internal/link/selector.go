package link

import (
	"cmp"
	"context"
	"slices"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// Selector holds an Edge's Links and chooses the one that carries its traffic.
type Selector struct {
	mu           sync.Mutex
	links        map[string]*Link
	preferred    string
	active       string
	replacements map[string]string
	aliases      map[string]string
	switched     time.Time
	selection    *selectionState
}

func newSelector(preferred string) *Selector {
	return &Selector{links: map[string]*Link{}, preferred: preferred, replacements: map[string]string{}, aliases: map[string]string{}}
}

// Replace excludes a redundant Link from selection before closing it. A saved
// preference for its candidate follows the retained Link on the same IP path.
func (e *Selector) Replace(old, replacement string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.links[old] == nil || e.links[replacement] == nil || old == replacement {
		return
	}
	for candidate, id := range e.aliases {
		if id == old {
			e.aliases[candidate] = replacement
		}
	}
	for id, target := range e.replacements {
		if target == old {
			e.replacements[id] = replacement
		}
	}
	e.aliases[e.links[old].Info().CandidateID] = replacement
	e.replacements[old] = replacement
}

func (e *Selector) ForgetReplacement(old string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if l := e.links[old]; l != nil && e.aliases[l.Info().CandidateID] == e.replacements[old] {
		delete(e.aliases, l.Info().CandidateID)
	}
	delete(e.replacements, old)
}
func (e *Selector) SetPreferred(candidate string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.preferred = candidate
}
func (e *Selector) Add(link *Link) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.selection != nil {
		link.setActive(false)
	}
	e.links[link.ID()] = link
	keep := func() bool { return e.keepOnFailure(link) }
	link.keep.Store(&keep)
	if e.selection != nil {
		// Propose a new Link as soon as it is healthy, not on the next Tick.
		up := e.Tick
		link.up.Store(&up)
		if link.loggedUp.Load() {
			e.advanceLocked(time.Now())
		}
	}
}

// keepOnFailure keeps the selected Link until another Link has taken over.
// During coordinated selection, either endpoint may still need the old
// channel until the switch has been confirmed.
func (e *Selector) keepOnFailure(l *Link) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.links[l.ID()] != l {
		return false
	}
	return e.active == l.ID() || e.selection != nil && !e.selection.confirmed && l.Held()
}

func (e *Selector) Remove(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.selection != nil {
		delete(e.selection.terms, id)
	}
	delete(e.links, id)
	delete(e.replacements, id)
	for old, target := range e.replacements {
		if target == id {
			delete(e.replacements, old)
		}
	}
	for candidate, target := range e.aliases {
		if target == id {
			delete(e.aliases, candidate)
		}
	}
	if e.active == id {
		e.active = ""
	}
}
func (e *Selector) Send(ctx context.Context, frame []byte) error {
	return e.SendBatch(ctx, [][]byte{frame})
}
func (e *Selector) SendBatch(ctx context.Context, frames [][]byte) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	selected := e.sendLinkLocked()
	if selected == nil {
		return ErrUnavailable
	}
	return selected.SendBatch(ctx, frames)
}
func (e *Selector) SendOwnedBatch(ctx context.Context, frames []*packetbuf.Buffer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	selected := e.sendLinkLocked()
	if selected == nil {
		packetbuf.ReleaseAll(frames)
		return ErrUnavailable
	}
	return selected.SendOwnedBatch(ctx, frames)
}
func (e *Selector) sendLinkLocked() *Link {
	// Coordinated selection is maintained by Tick and authenticated control
	// messages. A data packet must not scan or format every standby Link.
	selected := e.links[e.active]
	if e.selection == nil {
		selected = e.selectLocked(time.Now())
	} else if selected != nil && !selected.usable() {
		selected = nil
	}
	return selected
}

// Active returns the selected Link while it is healthy or held as the Edge's
// last path, or nil. Both ends of a coordinated Edge select the same Link.
func (e *Selector) Active() *Link {
	e.mu.Lock()
	defer e.mu.Unlock()
	l := e.links[e.active]
	if l == nil || !l.usable() {
		return nil
	}
	return l
}

func (e *Selector) Report() []model.LinkStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	var active *Link
	if e.selection != nil {
		// Reading status must not advance coordinated selection; Tick and
		// received messages drive it.
		active = e.links[e.active]
	} else {
		active = e.selectLocked(time.Now())
	}
	result := make([]model.LinkStatus, 0, len(e.links))
	newest := e.newestLocked()
	var preferred *Link
	for id, link := range e.links {
		if (link.Info().CandidateID == e.preferred || e.aliases[e.preferred] == id) && link.healthy() {
			preferred = link
		}
	}
	for id, link := range e.links {
		stats := link.Stats()
		stats.Active = link == active && (stats.Healthy || stats.Unhealthy)
		switch {
		case stats.Active && stats.Healthy:
			stats.State, stats.Reason = model.LinkSelected, model.LinkReason{}
		case stats.State != model.LinkHealthy:
		case e.links[e.replacements[id]] != nil && e.links[e.replacements[id]].healthy():
			stats.State, stats.Reason = model.LinkRetiring, model.LinkReason{Code: model.ReasonReplaced}
		case link.RenewalDue() && link.Created().Before(newest[stats.CandidateID]):
			stats.State, stats.Reason = model.LinkRetiring, model.LinkReason{Code: model.ReasonRenewal, Detail: "a newer Link of the candidate is up"}
		case e.selection != nil && e.selection.target == id && !e.selection.confirmed:
			stats.Reason = model.LinkReason{Code: model.ReasonHysteresis, Detail: "the switch to it awaits the other end"}
		case preferred != nil && preferred != link:
			stats.Reason = model.LinkReason{Code: model.ReasonLowerPriority, Detail: "the preferred candidate is up"}
		case active != nil:
			stats.Reason = model.LinkReason{Code: model.ReasonLowerPriority, Detail: "the selected Link is kept while it is healthy"}
		}
		result = append(result, stats)
	}
	slices.SortFunc(result, func(a, b model.LinkStatus) int { return cmp.Compare(a.LinkID, b.LinkID) })
	return result
}
func (e *Selector) selectLocked(now time.Time) *Link {
	if e.selection != nil {
		e.advanceLocked(now)
		active := e.links[e.active]
		if active != nil && active.usable() {
			return active
		}
		return nil
	}
	selected := e.bestLocked(now)
	if selected == nil {
		// Nothing healthy: stay on a held Link rather than drop traffic.
		if active := e.links[e.active]; active != nil && active.usable() {
			return active
		}
	}
	e.activateLocked(selected, now)
	return selected
}
func (e *Selector) activateLocked(selected *Link, now time.Time) {
	id := ""
	if selected != nil {
		id = selected.ID()
	}
	if e.active != id {
		if old := e.links[e.active]; old != nil {
			old.setActive(false)
		}
		e.active, e.switched = id, now
		if selected != nil {
			selected.setActive(true)
		}
	}
}
func (e *Selector) bestLocked(now time.Time) *Link {
	// An old Link remains usable until a healthy replacement for the same
	// candidate exists. Prefer that replacement before retiring the old Link.
	newest := e.newestLocked()
	var best, preferred, current *Link
	var bestRTT float64
	for id, link := range e.links {
		if replacement := e.links[e.replacements[id]]; replacement != nil && replacement.healthy() {
			continue
		}
		stats := link.Stats()
		if !stats.Healthy || link.RenewalDue() && link.Created().Before(newest[stats.CandidateID]) {
			continue
		}
		if id == e.active {
			current = link
		}
		if best == nil || fasterRTT(stats.RTTMillis, bestRTT) || stats.RTTMillis == bestRTT && id < best.ID() {
			best = link
			bestRTT = stats.RTTMillis
		}
		if (stats.CandidateID == e.preferred || e.aliases[e.preferred] == id) && (preferred == nil || (fasterRTT(stats.RTTMillis, preferred.Stats().RTTMillis) || stats.RTTMillis == preferred.Stats().RTTMillis && id < preferred.ID())) {
			preferred = link
		}
	}
	// Explicit preferences and mandatory Link replacement take precedence.
	// Otherwise a healthy current path is kept, whatever the RTT of the
	// others: lower latency on an equal-cost path is not better quality, and
	// a switch pauses the far end's sender until it commits. RTT only picks
	// the first path, or the next one after the current path fails.
	if preferred != nil {
		return preferred
	}
	if current != nil {
		return current
	}
	return best
}

// newestLocked is when each candidate's newest healthy Link started.
func (e *Selector) newestLocked() map[string]time.Time {
	newest := map[string]time.Time{}
	for _, l := range e.links {
		if l.healthy() && l.Created().After(newest[l.Info().CandidateID]) {
			newest[l.Info().CandidateID] = l.Created()
		}
	}
	return newest
}

// fasterRTT orders RTTs, an unmeasured one, zero, after every measured one:
// an accepted Link is healthy before its own first probe is answered.
func fasterRTT(a, b float64) bool {
	switch {
	case a == 0:
		return false
	case b == 0:
		return true
	}
	return a < b
}

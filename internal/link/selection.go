package link

import (
	"crypto/rand"
	"encoding/binary"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Selection is an authenticated control message received on the proposed Link.
// Its link identity is implicit in the channel, never supplied by the remote.
type Selection struct {
	kind     byte
	term     [16]byte
	sequence uint64
}

type selectionState struct {
	leader              bool
	term                [16]byte
	sequence            uint64
	target              string
	accepted, confirmed bool
	retry               time.Time
	// A Link belongs to exactly one leader incarnation. This also bounds memory
	// by live Links rather than accumulating all historical negotiation terms.
	terms map[string][16]byte
}

// NewSelector returns a Selector whose two ends agree on the active Link: the
// end with the lexicographically smaller Node ID decides. Both ends must have
// distinct validated Node IDs from the same Edge.
func NewSelector(local, remote model.ID, preferred string) *Selector {
	e := newSelector(preferred)
	e.selection = &selectionState{leader: local < remote, terms: map[string][16]byte{}}
	if e.selection.leader {
		rand.Read(e.selection.term[:])
	}
	return e
}

// Tick maintains selection even when no user packets or reports are requested.
func (e *Selector) Tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.selection != nil {
		e.advanceLocked(time.Now())
	}
}

func (l *Link) sendSelection(kind byte, term [16]byte, sequence uint64) {
	raw := make([]byte, wire.SelectionSize)
	raw[0] = kind
	copy(raw[1:17], term[:])
	binary.BigEndian.PutUint64(raw[17:], sequence)
	select {
	case l.control <- raw:
	default: // The Edge retries; never block forwarding on a full control queue.
	}
}

func (e *Selector) advanceLocked(now time.Time) {
	s := e.selection
	// A held Link stays selected until a healthy one replaces it.
	if active := e.links[e.active]; active != nil && !active.usable() {
		e.activateLocked(nil, now)
	}
	// A confirmed target that failed and recovered resumes at either end
	// without a new round: the other end is still on it or resumes it too,
	// and a new round clears confirmed before it changes the target.
	if e.active == "" && s.confirmed {
		if target := e.links[s.target]; target != nil && target.healthy() {
			e.activateLocked(target, now)
		}
	}
	if !s.leader {
		return
	}
	best := e.bestLocked(now)
	if best == nil {
		return
	}
	if best.ID() != s.target {
		s.sequence++
		s.target, s.accepted, s.confirmed, s.retry = best.ID(), false, false, time.Time{}
	}
	if s.confirmed || now.Before(s.retry) {
		return
	}
	kind := byte(wire.MsgPrepare)
	if s.accepted {
		kind = wire.MsgCommit
	}
	best.sendSelection(kind, s.term, s.sequence)
	s.retry = now.Add(100 * time.Millisecond)
}

// HandleSelection never trusts an announcement from another Edge, an unhealthy
// Link, a stale generation or the endpoint which is not the elected selector.
func (e *Selector) HandleSelection(l *Link, message Selection) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.selection
	if s == nil || e.links[l.ID()] != l || !l.healthy() {
		return
	}
	now := time.Now()
	if s.leader {
		if message.term != s.term || message.sequence != s.sequence || l.ID() != s.target {
			return
		}
		switch message.kind {
		case wire.MsgAccept:
			if !s.accepted {
				s.accepted = true
				e.activateLocked(l, now)
			}
			l.sendSelection(wire.MsgCommit, s.term, s.sequence)
			s.retry = now.Add(100 * time.Millisecond)
		case wire.MsgConfirm:
			if s.accepted {
				s.confirmed = true
			}
		}
		return
	}
	if message.kind != wire.MsgPrepare && message.kind != wire.MsgCommit {
		return
	}
	if term, ok := s.terms[l.ID()]; ok && term != message.term {
		return
	}
	s.terms[l.ID()] = message.term
	if message.term != s.term {
		if message.kind != wire.MsgPrepare {
			return
		}
		// Restarted/reconfigured leaders establish fresh authenticated channels.
		// Wait for all healthy channels from the previous incarnation to leave;
		// delayed old datagrams cannot reset the new incarnation's sequence.
		for id, term := range s.terms {
			if term == s.term && e.links[id] != nil && e.links[id].healthy() {
				return
			}
		}
		e.activateLocked(nil, now)
		s.term, s.sequence, s.target = message.term, 0, ""
		s.accepted, s.confirmed = false, false
	}
	if message.sequence < s.sequence {
		return
	}
	if message.sequence == s.sequence && l.ID() != s.target {
		return
	}
	switch message.kind {
	case wire.MsgPrepare:
		if message.sequence > s.sequence {
			// Quiesce the previous sender BEFORE granting the new Link. The leader
			// continues on the old Link until this acceptance arrives, then switches
			// and commits. Thus the two senders never select different Links.
			e.activateLocked(nil, now)
			s.sequence, s.target, s.accepted, s.confirmed = message.sequence, l.ID(), true, false
		}
		l.sendSelection(wire.MsgAccept, s.term, s.sequence)
	case wire.MsgCommit:
		if message.sequence != s.sequence || !s.accepted {
			return
		}
		e.activateLocked(l, now)
		s.confirmed = true
		l.sendSelection(wire.MsgConfirm, s.term, s.sequence)
	}
}

// CanRetire keeps the old Link until both senders have completed a switch.
// Unselected standby Links may then be removed after their replacement heals.
func (e *Selector) CanRetire(id string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.active != id && (e.selection == nil || e.selection.confirmed && e.selection.target != id)
}

package noisev2

import (
	"sync"
	"time"
)

const (
	// HandshakeReorderWindow allows concurrent multi-path handshakes from one
	// peer to arrive out of order without rejecting the slower path, while
	// bounding seen ephemeral public keys per peer.
	HandshakeReorderWindow = uint64(5 * time.Second)
	maxRecentEphemerals    = 64
)

type peerReplayState struct {
	highest uint64
	ring    [maxRecentEphemerals][32]byte
	next    int
	count   int
}

// ReplayFilter rejects replayed or stale initiator handshakes using a sliding
// timestamp floor combined with initiator ephemeral-key deduplication.
type ReplayFilter struct {
	mu    sync.Mutex
	peers map[[32]byte]*peerReplayState
}

func (r *ReplayFilter) Accept(peerStatic, ephemeral [32]byte, timestamp uint64) bool {
	if timestamp == 0 || ephemeral == ([32]byte{}) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peers == nil {
		r.peers = map[[32]byte]*peerReplayState{}
	}
	st := r.peers[peerStatic]
	if st == nil {
		st = &peerReplayState{}
		r.peers[peerStatic] = st
	}
	for i := 0; i < st.count; i++ {
		if st.ring[i] == ephemeral {
			return false
		}
	}
	if st.highest > HandshakeReorderWindow && timestamp <= st.highest-HandshakeReorderWindow {
		return false
	}
	st.ring[st.next] = ephemeral
	st.next = (st.next + 1) % maxRecentEphemerals
	if st.count < maxRecentEphemerals {
		st.count++
	}
	if timestamp > st.highest {
		st.highest = timestamp
	}
	return true
}

// Prune removes state for peer static keys no longer present in keep.
func (r *ReplayFilter) Prune(keep map[[32]byte]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.peers {
		if !keep[k] {
			delete(r.peers, k)
		}
	}
}

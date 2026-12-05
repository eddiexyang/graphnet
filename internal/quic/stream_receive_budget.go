package quic

import (
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/quic/internal/monotime"
	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
)

const (
	streamBudgetIdle      = time.Second
	streamBudgetSweepStep = 250 * time.Millisecond
)

// StreamReceiveBudget dynamically shares a byte budget across receive streams
// (within a single connection or across multiple connections and transports).
// Control and packet streams marked exempt do not draw from this budget.
type StreamReceiveBudget struct {
	limit            atomic.Uint64
	committed        atomic.Int64
	consumingStreams atomic.Int64
	stalledBytes     atomic.Int64
	extConsuming     atomic.Int64
	extStalled       atomic.Int64
	lastSweep        atomic.Int64

	mu      sync.Mutex
	streams map[*streamFlowController]struct{}
}

// NewStreamReceiveBudget creates a shared stream receive window budget of limit bytes.
func NewStreamReceiveBudget(limit uint64) *StreamReceiveBudget {
	b := &StreamReceiveBudget{
		streams: make(map[*streamFlowController]struct{}),
	}
	b.limit.Store(limit)
	return b
}

// SetLimit updates the total byte budget.
func (b *StreamReceiveBudget) SetLimit(limit uint64) {
	if b != nil {
		b.limit.Store(limit)
	}
}

// SetExternal updates stream and stalled-byte counts from non-QUIC transports
// sharing the same memory budget.
func (b *StreamReceiveBudget) SetExternal(consuming int64, stalledBytes int64) {
	if b == nil {
		return
	}
	b.extConsuming.Store(max(0, consuming))
	b.extStalled.Store(max(0, stalledBytes))
}

// Stats returns the current QUIC consuming stream count, QUIC stalled bytes,
// and total QUIC committed stream window bytes.
func (b *StreamReceiveBudget) Stats() (consuming int64, stalled uint64, committed uint64) {
	if b == nil {
		return 0, 0, 0
	}
	b.maybeSweep(monotime.Now())
	c := max(int64(0), b.consumingStreams.Load())
	s := max(int64(0), b.stalledBytes.Load())
	cm := max(int64(0), b.committed.Load())
	return c, uint64(s), uint64(cm)
}

func (b *StreamReceiveBudget) register(fc *streamFlowController) {
	b.mu.Lock()
	b.streams[fc] = struct{}{}
	b.mu.Unlock()
	b.consumingStreams.Add(1)
}

func (b *StreamReceiveBudget) unregister(fc *streamFlowController, stalledPrev int64) {
	b.mu.Lock()
	delete(b.streams, fc)
	b.mu.Unlock()
	if stalledPrev > 0 {
		b.stalledBytes.Add(-stalledPrev)
	} else {
		b.consumingStreams.Add(-1)
	}
}

func (b *StreamReceiveBudget) maybeSweep(now monotime.Time) {
	nowNS := int64(now)
	prev := b.lastSweep.Load()
	if prev != 0 && time.Duration(nowNS-prev) < streamBudgetSweepStep {
		return
	}
	if !b.lastSweep.CompareAndSwap(prev, nowNS) {
		return
	}

	b.mu.Lock()
	var consuming int64
	var stalled int64
	for fc := range b.streams {
		isConsuming, sBytes := fc.sampleIdleAtomic(now)
		if isConsuming {
			consuming++
		} else {
			stalled += sBytes
		}
	}
	b.consumingStreams.Store(consuming)
	b.stalledBytes.Store(stalled)
	b.mu.Unlock()
}

func (b *StreamReceiveBudget) targetWindow(
	minWin, maxWin, bytesRead, selfHeld protocol.ByteCount,
	now monotime.Time,
) protocol.ByteCount {
	b.maybeSweep(now)
	limit := protocol.ByteCount(b.limit.Load())
	if limit == 0 {
		return maxWin
	}

	totalStalled := protocol.ByteCount(max(int64(0), b.stalledBytes.Load()+b.extStalled.Load()))
	avail := limit
	if totalStalled >= avail {
		avail = 0
	} else {
		avail -= totalStalled
	}

	divisor := max(int64(1), b.consumingStreams.Load()+b.extConsuming.Load())
	share := max(minWin, avail/protocol.ByteCount(divisor))

	totalCommitted := protocol.ByteCount(max(int64(0), b.committed.Load()+b.extStalled.Load()))
	var othersCommitted protocol.ByteCount
	if totalCommitted > selfHeld {
		othersCommitted = totalCommitted - selfHeld
	}
	hardRoom := minWin
	if limit > othersCommitted {
		hardRoom = max(minWin, limit-othersCommitted)
	}

	win := min(maxWin, share, hardRoom)
	return max(minWin, win)
}

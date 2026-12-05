package quic

import (
	"fmt"
	"sync/atomic"

	"github.com/eddiexyang/graphnet/internal/quic/internal/monotime"
	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
	"github.com/eddiexyang/graphnet/internal/quic/internal/qerr"
	"github.com/eddiexyang/graphnet/internal/quic/internal/utils"
)

type streamFlowController struct {
	receiveFlowController

	bytesSent     protocol.ByteCount
	sendWindow    protocol.ByteCount
	lastBlockedAt protocol.ByteCount

	streamID protocol.StreamID

	connection *connectionFlowController

	receivedFinalOffset bool

	minWindowSize  protocol.ByteCount
	pendingBudget  *StreamReceiveBudget
	budget         *StreamReceiveBudget
	inBudget       bool
	exempt         bool
	budgetHeld     protocol.ByteCount
	atomicHeld     atomic.Int64
	lastReadNano   atomic.Int64
	stalledCharged atomic.Int64
}

// newStreamFlowController gets a new flow controller for a stream.
func newStreamFlowController(
	streamID protocol.StreamID,
	cfc *connectionFlowController,
	receiveWindow protocol.ByteCount,
	maxReceiveWindow protocol.ByteCount,
	initialSendWindow protocol.ByteCount,
	rttStats *utils.RTTStats,
	logger utils.Logger,
) *streamFlowController {
	return &streamFlowController{
		streamID:      streamID,
		connection:    cfc,
		sendWindow:    initialSendWindow,
		minWindowSize: receiveWindow,
		receiveFlowController: receiveFlowController{
			rttStats:             rttStats,
			receiveWindow:        receiveWindow,
			receiveWindowSize:    receiveWindow,
			maxReceiveWindowSize: maxReceiveWindow,
			logger:               logger,
		},
	}
}

func (c *streamFlowController) attachReceiveBudget(b *StreamReceiveBudget) {
	if b == nil || c.streamID == 0 {
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.exempt || c.inBudget || c.receivedFinalOffset {
		return
	}
	c.budget = b
	c.inBudget = true
	c.lastReadNano.Store(int64(monotime.Now()))
	c.stalledCharged.Store(0)
	c.setBudgetHeldLocked(c.receiveWindow - c.bytesRead)
	b.register(c)
}

func (c *streamFlowController) SetExempt(exempt bool) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.exempt == exempt {
		return
	}
	c.exempt = exempt
	if exempt && c.inBudget {
		c.releaseBudgetLocked()
	}
}

func (c *streamFlowController) ReleaseBudget() {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	c.releaseBudgetLocked()
}

func (c *streamFlowController) setBudgetHeldLocked(want protocol.ByteCount) {
	if !c.inBudget || c.budget == nil {
		return
	}
	if want < 0 {
		want = 0
	}
	delta := int64(want) - int64(c.budgetHeld)
	if delta != 0 {
		c.budget.committed.Add(delta)
		c.budgetHeld = want
		c.atomicHeld.Store(int64(want))
	}
}

func (c *streamFlowController) releaseBudgetLocked() {
	if !c.inBudget || c.budget == nil {
		return
	}
	b := c.budget
	stalledPrev := c.stalledCharged.Swap(0)
	c.setBudgetHeldLocked(0)
	c.atomicHeld.Store(0)
	c.inBudget = false
	b.unregister(c, stalledPrev)
}

func (c *streamFlowController) sampleIdleAtomic(now monotime.Time) (consuming bool, stalled int64) {
	last := monotime.Time(c.lastReadNano.Load())
	held := max(int64(0), c.atomicHeld.Load())
	if !last.IsZero() && now.Sub(last) < streamBudgetIdle {
		c.stalledCharged.Store(0)
		return true, 0
	}
	c.stalledCharged.Store(held)
	return false, held
}

// UpdateHighestReceived updates the highestReceived value, if the offset is higher.
func (c *streamFlowController) UpdateHighestReceived(offset protocol.ByteCount, final bool, now monotime.Time) error {
	// If the final offset for this stream is already known, check for consistency.
	if c.receivedFinalOffset {
		// If we receive another final offset, check that it's the same.
		if final && offset != c.highestReceived {
			return &qerr.TransportError{
				ErrorCode:    qerr.FinalSizeError,
				ErrorMessage: fmt.Sprintf("received inconsistent final offset for stream %d (old: %d, new: %d bytes)", c.streamID, c.highestReceived, offset),
			}
		}
		// Check that the offset is below the final offset.
		if offset > c.highestReceived {
			return &qerr.TransportError{
				ErrorCode:    qerr.FinalSizeError,
				ErrorMessage: fmt.Sprintf("received offset %d for stream %d, but final offset was already received at %d", offset, c.streamID, c.highestReceived),
			}
		}
	}

	if final {
		c.receivedFinalOffset = true
	}
	if offset == c.highestReceived {
		if final {
			c.mutex.Lock()
			c.setBudgetHeldLocked(c.highestReceived - c.bytesRead)
			c.mutex.Unlock()
		}
		return nil
	}
	// A higher offset was received before. This can happen due to reordering.
	if offset < c.highestReceived {
		if final {
			return &qerr.TransportError{
				ErrorCode:    qerr.FinalSizeError,
				ErrorMessage: fmt.Sprintf("received final offset %d for stream %d, but already received offset %d before", offset, c.streamID, c.highestReceived),
			}
		}
		return nil
	}

	// If this is the first frame received for this stream, start flow-control auto-tuning.
	if c.highestReceived == 0 {
		c.startNewAutoTuningEpoch(now)
	}
	increment := offset - c.highestReceived
	c.highestReceived = offset

	if c.checkFlowControlViolation() {
		return &qerr.TransportError{
			ErrorCode:    qerr.FlowControlError,
			ErrorMessage: fmt.Sprintf("received %d bytes on stream %d, allowed %d bytes", offset, c.streamID, c.receiveWindow),
		}
	}
	if final {
		c.mutex.Lock()
		c.setBudgetHeldLocked(c.highestReceived - c.bytesRead)
		c.mutex.Unlock()
	}
	return c.connection.IncrementHighestReceived(increment, now)
}

func (c *streamFlowController) AddBytesRead(n protocol.ByteCount) (hasStreamWindowUpdate, hasConnWindowUpdate bool) {
	c.mutex.Lock()
	now := monotime.Now()
	c.addBytesRead(n)
	if c.inBudget && c.budget != nil {
		c.lastReadNano.Store(int64(now))
		if prev := c.stalledCharged.Swap(0); prev > 0 {
			c.budget.stalledBytes.Add(-prev)
			c.budget.consumingStreams.Add(1)
		}
		if c.receivedFinalOffset {
			c.setBudgetHeldLocked(c.highestReceived - c.bytesRead)
		} else {
			c.setBudgetHeldLocked(c.receiveWindow - c.bytesRead)
		}
		effWin := min(
			c.receiveWindowSize,
			c.budget.targetWindow(c.minWindowSize, c.maxReceiveWindowSize, c.bytesRead, c.budgetHeld, now),
		)
		bytesRemaining := c.receiveWindow - c.bytesRead
		hasStreamWindowUpdate = !c.receivedFinalOffset &&
			bytesRemaining <= protocol.ByteCount(float64(effWin)*(1-protocol.WindowUpdateThreshold))
	} else {
		hasStreamWindowUpdate = c.shouldQueueWindowUpdate()
	}
	c.mutex.Unlock()
	hasConnWindowUpdate = c.connection.AddBytesRead(n)
	return
}

func (c *streamFlowController) Abandon() {
	c.mutex.Lock()
	unread := c.highestReceived - c.bytesRead
	c.bytesRead = c.highestReceived
	c.releaseBudgetLocked()
	c.mutex.Unlock()
	if unread > 0 {
		c.connection.AddBytesRead(unread)
	}
}

func (c *streamFlowController) UpdateSendWindow(offset protocol.ByteCount) (updated bool) {
	if offset > c.sendWindow {
		c.sendWindow = offset
		return true
	}
	return false
}

// TryAddBytesSent adds n bytes if sufficient stream- and connection-level send credit is available.
func (c *streamFlowController) TryAddBytesSent(n protocol.ByteCount) bool {
	if c.bytesSent > c.sendWindow || n > c.sendWindow-c.bytesSent {
		return false
	}
	if !c.connection.TryAddBytesSent(n) {
		return false
	}
	c.bytesSent += n
	return true
}

// AddBytesSentWithLimiter adds the limiter-approved portion of the available stream- and connection-level send credit.
func (c *streamFlowController) AddBytesSentWithLimiter(
	n protocol.ByteCount,
	limiter func(int) int,
) (protocol.ByteCount, bool) {
	if c.bytesSent >= c.sendWindow {
		return 0, false
	}
	n = min(n, c.sendWindow-c.bytesSent)
	added, limited := c.connection.AddBytesSentWithLimiter(n, limiter)
	c.bytesSent += added
	return added, limited
}

func (c *streamFlowController) SendWindowSize() protocol.ByteCount {
	return min(c.sendWindow-c.bytesSent, c.connection.SendWindowSize())
}

func (c *streamFlowController) IsNewlyBlocked() bool {
	blocked, _ := c.isNewlyBlocked()
	return blocked
}

func (c *streamFlowController) isNewlyBlocked() (bool, protocol.ByteCount) {
	if c.bytesSent < c.sendWindow || c.sendWindow == c.lastBlockedAt {
		return false, 0
	}
	c.lastBlockedAt = c.sendWindow
	return true, c.sendWindow
}

func (c *streamFlowController) shouldQueueWindowUpdate() bool {
	return !c.receivedFinalOffset && c.hasWindowUpdate()
}

func (c *streamFlowController) GetWindowUpdate(now monotime.Time) protocol.ByteCount {
	// If we already received the final offset for this stream, the peer won't need any additional flow control credit.
	if c.receivedFinalOffset {
		return 0
	}

	c.mutex.Lock()
	defer c.mutex.Unlock()

	oldWindowSize := c.receiveWindowSize
	if c.inBudget && c.budget != nil {
		c.maybeAdjustWindowSize(now)
		capWin := c.budget.targetWindow(c.minWindowSize, c.maxReceiveWindowSize, c.bytesRead, c.budgetHeld, now)
		effSize := min(c.receiveWindowSize, capWin)
		bytesRemaining := c.receiveWindow - c.bytesRead
		if bytesRemaining > protocol.ByteCount(float64(effSize)*(1-protocol.WindowUpdateThreshold)) {
			return 0
		}
		newWin := c.bytesRead + effSize
		if newWin <= c.receiveWindow {
			return 0
		}
		c.receiveWindow = newWin
		c.setBudgetHeldLocked(c.receiveWindow - c.bytesRead)
		if effSize > oldWindowSize {
			c.connection.EnsureMinimumWindowSize(
				protocol.ByteCount(float64(effSize)*protocol.ConnectionFlowControlMultiplier),
				now,
			)
		}
		return newWin
	}

	offset := c.getWindowUpdate(now)
	if c.receiveWindowSize > oldWindowSize { // auto-tuning enlarged the window size
		c.logger.Debugf("Increasing receive flow control window for stream %d to %d", c.streamID, c.receiveWindowSize)
		c.connection.EnsureMinimumWindowSize(
			protocol.ByteCount(float64(c.receiveWindowSize)*protocol.ConnectionFlowControlMultiplier),
			now,
		)
	}
	return offset
}

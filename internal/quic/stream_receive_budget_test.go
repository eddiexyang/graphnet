package quic

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/quic/internal/monotime"
	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
	"github.com/eddiexyang/graphnet/internal/quic/internal/utils"
	"github.com/eddiexyang/graphnet/internal/quic/internal/wire"
	"github.com/stretchr/testify/require"
)

func TestPushCompactReleasesPacketBufferImmediately(t *testing.T) {
	s := newFrameSorter()
	released := 0

	chunk1 := bytes.Repeat([]byte("a"), 1200)
	chunk2 := bytes.Repeat([]byte("b"), 1200)
	chunk3 := bytes.Repeat([]byte("c"), 1200)

	// Out-of-order third chunk, then first and second chunks.
	require.NoError(t, s.PushCompact(chunk3, 2400, func() { released++ }, false))
	require.Equal(t, 1, released)

	require.NoError(t, s.PushCompact(chunk1, 0, func() { released++ }, false))
	require.Equal(t, 2, released)

	require.NoError(t, s.PushCompact(chunk2, 1200, func() { released++ }, false))
	require.Equal(t, 3, released)

	// chunk1 and chunk2 should have coalesced into one slab entry at offset 0.
	off, data, done := s.Pop()
	require.Equal(t, protocol.ByteCount(0), off)
	require.Equal(t, append(append([]byte{}, chunk1...), chunk2...), data)
	if done != nil {
		done()
	}

	off, data, done = s.Pop()
	require.Equal(t, protocol.ByteCount(2400), off)
	require.Equal(t, chunk3, data)
	if done != nil {
		done()
	}
	require.False(t, s.HasMoreData())
}

type noopStreamSender struct {
	cfc *connectionFlowController
}

func (n noopStreamSender) onHasConnectionData() {
	if n.cfc != nil {
		n.cfc.GetWindowUpdate(monotime.Now())
	}
}
func (noopStreamSender) onHasStreamData(protocol.StreamID, *SendStream)                      {}
func (noopStreamSender) onHasStreamRetransmission(protocol.StreamID, *SendStream)            {}
func (noopStreamSender) onHasStreamControlFrame(protocol.StreamID, streamControlFrameGetter) {}
func (noopStreamSender) updateStreamPriority(protocol.StreamID)                              {}
func (noopStreamSender) recordStreamPriorityUpdated(protocol.StreamID, int8, bool)           {}
func (noopStreamSender) onStreamCompleted(protocol.StreamID)                                 {}

func TestStreamReceiveBudgetBoundsAndReleases(t *testing.T) {
	const (
		connMax   = 16 << 20
		budgetCap = 12 << 20
		initWin   = 16 << 10
		maxStream = 12 << 20
	)
	rtt := utils.NewRTTStats()
	rtt.UpdateRTT(80*time.Millisecond, 0)
	cfc := newConnectionFlowController(connMax, connMax, func(protocol.ByteCount) bool { return true }, rtt, utils.DefaultLogger)
	budget := NewStreamReceiveBudget(budgetCap)

	makeDataStream := func(id protocol.StreamID) *ReceiveStream {
		fc := newStreamFlowController(id, cfc, initWin, maxStream, maxStream, rtt, utils.DefaultLogger)
		fc.pendingBudget = budget
		return newReceiveStream(id, noopStreamSender{cfc: cfc}, fc)
	}

	streams := make([]*ReceiveStream, 8)
	for i := range streams {
		streams[i] = makeDataStream(protocol.StreamID(4 + i*4))
	}
	consuming, _, committed := budget.Stats()
	require.Equal(t, int64(8), consuming)
	require.Equal(t, uint64(8*initWin), committed)

	// Pump and read several epochs so each stream ramps up to its fair share (12 MiB / 8 = 1.5 MiB).
	payload := make([]byte, 16<<10)
	readBuf := make([]byte, 32<<10)
	offsets := make([]protocol.ByteCount, 8)
	now := monotime.Now()
	for round := 0; round < 200; round++ {
		now = now.Add(2 * time.Millisecond)
		for i, rs := range streams {
			sendable := min(protocol.ByteCount(len(payload)), rs.flowController.receiveWindow-offsets[i])
			if sendable > 0 {
				require.NoError(t, rs.handleStreamFrame(&wire.StreamFrame{
					StreamID: rs.streamID,
					Offset:   offsets[i],
					Data:     payload[:sendable],
				}, now))
				offsets[i] += sendable
				_, err := rs.Read(readBuf)
				require.NoError(t, err)
			}
			_, _, _ = rs.getControlFrame(now)
		}
	}

	_, _, committed = budget.Stats()
	require.LessOrEqual(t, committed, uint64(budgetCap))
	// Connection window headroom >= 4 MiB must remain above committed data windows.
	require.GreaterOrEqual(t, uint64(connMax)-committed, uint64(4<<20))

	// Exempting a priority-1 stream immediately removes it from budget accounting.
	streams[0].flowController.SetExempt(true)
	consumingAfterExempt, _, _ := budget.Stats()
	require.Equal(t, int64(7), consumingAfterExempt)

	// Cancelling/closing remaining streams returns committed bytes to zero.
	for i := 1; i < 4; i++ {
		streams[i].CancelRead(1)
	}
	// Normal FIN + EOF on stream 4.
	require.NoError(t, streams[4].handleStreamFrame(&wire.StreamFrame{
		StreamID: streams[4].streamID,
		Offset:   offsets[4],
		Fin:      true,
	}, now))
	_, err := streams[4].Read(readBuf)
	require.Equal(t, io.EOF, err)
	for i := 5; i < 8; i++ {
		streams[i].closeForShutdown(io.ErrUnexpectedEOF)
	}

	consumingEnd, stalledEnd, committedEnd := budget.Stats()
	require.Zero(t, consumingEnd)
	require.Zero(t, stalledEnd)
	require.Zero(t, committedEnd)
}

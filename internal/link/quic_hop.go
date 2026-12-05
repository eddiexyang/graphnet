package link

import (
	"context"
	"encoding/binary"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Substream is one ordered, AEAD-authenticated bidirectional stream multiplexed
// alongside Stream 0 on the same Link connection.
type Substream interface {
	StreamID() uint64
	SendRecord(kind byte, body []byte) (bool, error)
	SendRecordBatch(kind byte, bodies [][]byte) error
	// SendRecordChunks sends one record per body in a single write,
	// reporting whether any byte was written before an error.
	SendRecordChunks(kind byte, bodies [][]byte) (bool, error)
	ReceiveOwnedRecord() (kind byte, body []byte, owner *packetbuf.Buffer, err error)
	SetPriority(urgency int8, incremental bool)
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	CloseWrite() error
	Cancel(code uint64)
	Close() error
}

// SubstreamProvider supplies native transport substreams for a QUIC Link.
type SubstreamProvider struct {
	Open      func(ctx context.Context, urgency int8, incremental bool) (Substream, error)
	Accept    func(ctx context.Context) (Substream, error)
	ErrorCode func(error) (uint64, bool)
}

// QUICStreamHandler manages per-hop native QUIC byte streams on an Edge.
type QUICStreamHandler interface {
	QUICStreamsReady(*Link)
	AcceptQUICStream(l *Link, sub Substream, firstKind byte, firstBody []byte, firstOwner *packetbuf.Buffer)
	ReceiveHopDelivered(l *Link, streamID, consumed, delivered uint64, finConsumed, explicit bool)
	// LinkHealthy reports that a Link carrying QUIC hop streams became healthy.
	LinkHealthy(*Link)
}

type hopAckEntry struct {
	consumed    uint64
	delivered   uint64
	finConsumed bool
	explicit    bool
	queued      bool
}

func (l *Link) QUICStreams() bool { return l.quicStreams.Load() }

func (l *Link) OpenSubstream(ctx context.Context, urgency int8, incremental bool) (Substream, error) {
	if l.options.Substreams == nil || l.options.Substreams.Open == nil {
		return nil, ErrUnavailable
	}
	return l.options.Substreams.Open(ctx, urgency, incremental)
}

func (l *Link) SubstreamErrorCode(err error) (uint64, bool) {
	if l.options.Substreams == nil || l.options.Substreams.ErrorCode == nil {
		return 0, false
	}
	return l.options.Substreams.ErrorCode(err)
}

func (l *Link) AddRX(n uint64) { l.rx.Add(n) }
func (l *Link) AddTX(n uint64) { l.tx.Add(n) }
func (l *Link) SawStream(now time.Time) {
	l.sawStream(now)
}

// SendHopDelivered coalesces a native QUIC hop stream's session delivery state
// for transmission on Stream 0 without blocking or dropping the latest offset.
func (l *Link) SendHopDelivered(streamID, consumed, delivered uint64, finConsumed, explicit bool) {
	l.hopAckMu.Lock()
	if l.hopAcks == nil {
		l.hopAcks = map[uint64]hopAckEntry{}
	}
	cur := l.hopAcks[streamID]
	if consumed > cur.consumed {
		cur.consumed = consumed
	}
	if finConsumed {
		cur.finConsumed = true
	}
	if explicit {
		cur.explicit = true
		if delivered > cur.delivered {
			cur.delivered = delivered
		}
	}
	if !cur.queued {
		cur.queued = true
		l.hopAckOrder = append(l.hopAckOrder, streamID)
	}
	l.hopAcks[streamID] = cur
	l.hopAckMu.Unlock()
	select {
	case l.hopAckWake <- struct{}{}:
	default:
	}
}

func (l *Link) pullHopAcks(dst [][]byte) int {
	l.hopAckMu.Lock()
	defer l.hopAckMu.Unlock()
	n := 0
	for n < len(dst) && len(l.hopAckOrder) > 0 {
		id := l.hopAckOrder[0]
		l.hopAckOrder = l.hopAckOrder[1:]
		entry, ok := l.hopAcks[id]
		delete(l.hopAcks, id)
		if !ok {
			continue
		}
		raw := make([]byte, wire.HopDeliveredSize)
		raw[0] = wire.MsgHopDelivered
		var flags byte
		if entry.finConsumed {
			flags |= wire.HopFlagFin
		}
		if entry.explicit {
			flags |= wire.HopFlagExplicit
		}
		raw[1] = flags
		binary.BigEndian.PutUint64(raw[2:10], id)
		binary.BigEndian.PutUint64(raw[10:18], entry.consumed)
		binary.BigEndian.PutUint64(raw[18:26], entry.delivered)
		dst[n] = raw
		n++
	}
	if len(l.hopAckOrder) > 0 {
		select {
		case l.hopAckWake <- struct{}{}:
		default:
		}
	}
	return n
}

func (l *Link) acceptSubstreamsLoop() {
	defer l.wg.Done()
	if l.options.Substreams == nil || l.options.Substreams.Accept == nil {
		return
	}
	for {
		sub, err := l.options.Substreams.Accept(l.ctx)
		if err != nil {
			return
		}
		l.wg.Add(1)
		go func(sub Substream) {
			defer l.wg.Done()
			// Bound initial record wait so an idle uninitialized stream cannot linger.
			_ = sub.SetReadDeadline(time.Now().Add(10 * time.Second))
			kind, body, owner, err := sub.ReceiveOwnedRecord()
			_ = sub.SetReadDeadline(time.Time{})
			if err != nil {
				owner.Release()
				sub.Close()
				return
			}
			switch kind {
			case wire.RecordHopData, wire.RecordHopFin:
				sub.SetPriority(3, true)
				if l.options.QUICStreamHandler == nil {
					owner.Release()
					sub.Close()
					return
				}
				l.options.QUICStreamHandler.AcceptQUICStream(l, sub, kind, body, owner)
			default:
				owner.Release()
				sub.Close()
			}
		}(sub)
	}
}

package link

import (
	"encoding/binary"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func (l *Link) readLoop() {
	var ownedPending []*packetbuf.Buffer
	var current *packetbuf.Buffer
	var ready [packetbuf.BatchSize]*packetbuf.Buffer
	count := 0
	flush := func() {
		if count == 0 {
			return
		}
		l.dropped.Add(uint64(l.ownedPackets.Put(ready[:count])))
		clear(ready[:count])
		count = 0
	}
	defer l.wg.Done()
	defer func() { current.Release(); packetbuf.ReleaseAll(ownedPending); packetbuf.ReleaseAll(ready[:count]) }()
	defer l.stop()
	for {
		current.Release()
		current = nil
		if len(ownedPending) == 0 {
			flush()
			var err error
			ownedPending, err = l.channel.ReceiveOwnedBatch(l.ctx)
			if err != nil || len(ownedPending) == 0 {
				return
			}
		}
		current, ownedPending[0] = ownedPending[0], nil
		ownedPending = ownedPending[1:]
		raw := current.Data
		if len(raw) == 0 {
			return
		}
		switch raw[0] {
		case wire.MsgPath, wire.MsgRetire, wire.MsgRetired:
			if !l.handlePathControl(raw) {
				return
			}
		case wire.MsgData:
			// IP packets only arrive as wire.MsgIP.
			if len(raw) <= wire.OverlayHeaderSize+1 || len(raw) > wire.MaxOverlayFrame+1 || wire.OverlayKind(raw[1:]) == wire.OverlayIP {
				return
			}
			l.rx.Add(uint64(len(raw) - 1))
			current.Advance(1)
			ready[count], current = current, nil
			count++
			if count == len(ready) {
				flush()
			}
		case wire.MsgIP:
			if len(raw) <= 2 || len(raw)-2 > wire.MaxIPPacket {
				return
			}
			buffer := packetbuf.Get(wire.OverlayHeaderSize + len(raw) - 2)
			if !l.headers.Rebuild(buffer.Data[:wire.OverlayHeaderSize], l.networkWire, raw[1], raw[2:]) {
				buffer.Release()
				l.dropped.Add(1)
				continue
			}
			copy(buffer.Data[wire.OverlayHeaderSize:], raw[2:])
			l.rx.Add(uint64(len(buffer.Data)))
			ready[count] = buffer
			count++
			if count == len(ready) {
				flush()
			}
		case wire.MsgQUICStreamHello:
			if len(raw) != wire.HelloSize || l.streamsReady.Load() || !l.options.QUICStreams || l.options.QUICStreamHello || l.info.Transport != model.QUIC || l.options.Substreams == nil || l.options.QUICStreamHandler == nil {
				return
			}
			l.sizeProbeUnsupported()
			if !l.quicStreams.Swap(true) {
				l.streamsReady.Store(true)
				l.startQUICSubstreams(true)
				l.options.QUICStreamHandler.QUICStreamsReady(l)
			}
		case wire.MsgHopDelivered:
			if !l.quicStreams.Load() || len(raw) != wire.HopDeliveredSize {
				return
			}
			flags := raw[1]
			streamID := binary.BigEndian.Uint64(raw[2:10])
			consumed := binary.BigEndian.Uint64(raw[10:18])
			delivered := binary.BigEndian.Uint64(raw[18:26])
			l.options.QUICStreamHandler.ReceiveHopDelivered(l, streamID, consumed, delivered, flags&wire.HopFlagFin != 0, flags&wire.HopFlagExplicit != 0)
			l.sawStream(time.Now())
		case wire.MsgStreamHello:
			if len(raw) != wire.HelloSize || l.options.Streams == nil || l.options.StreamHello || !l.tcpBacked() {
				return
			}
			l.sizeProbeUnsupported()
			if !l.quicStreams.Load() && !l.streamsReady.Swap(true) {
				l.options.Streams.StreamsReady(l)
			}
		case wire.MsgResumeHello:
			if len(raw) != wire.HelloSize || !l.options.Resume || l.options.Accepted {
				return
			}
			l.sizeProbeUnsupported()
			l.resume.Store(true)
		case wire.MsgWindowHello:
			if len(raw) != wire.HelloSize || !l.options.Windows || l.options.Accepted {
				return
			}
			l.sizeProbeUnsupported()
			l.windows.Store(true)
		case wire.MsgLinkStateHello:
			if len(raw) != wire.HelloSize || l.options.LinkState == nil || l.options.LinkStateHello {
				return
			}
			l.sizeProbeUnsupported()
			if !l.linkStateReady.Swap(true) {
				l.options.LinkState.LinkStateReady(l)
			}
		case wire.MsgLinkState:
			if !l.linkStateReady.Load() || len(raw) < 2 {
				return
			}
			l.options.LinkState.ReceiveLinkState(l, raw[1:])
		case wire.MsgStream:
			if !l.streamsReady.Load() {
				return
			}
			l.rx.Add(uint64(len(raw) - 1))
			if !l.options.Streams.ReceiveStream(l, raw[1:], current) {
				return
			}
			l.sawStream(time.Now())
		case wire.MsgPing:
			if len(raw) != wire.PingSize {
				return
			}
			if !l.receivePing(binary.BigEndian.Uint64(raw[1:9]), binary.BigEndian.Uint64(raw[9:]), time.Now()) {
				continue
			}
			response := append([]byte{}, raw[:wire.PongSize]...)
			response[0] = wire.MsgPong
			select {
			case l.control <- response:
			case <-l.ctx.Done():
				return
			default:
			}
		case wire.MsgPrepare, wire.MsgAccept, wire.MsgCommit, wire.MsgConfirm:
			if len(raw) != wire.SelectionSize {
				return
			}
			message := Selection{kind: raw[0], sequence: binary.BigEndian.Uint64(raw[17:])}
			copy(message.term[:], raw[1:17])
			if message.sequence == 0 || message.term == [16]byte{} {
				return
			}
			select {
			case l.selection <- message:
			default:
			}
		case wire.MsgPong:
			if len(raw) != wire.PongSize {
				return
			}
			nonce := binary.BigEndian.Uint64(raw[1:])
			l.sizeProbeUnsupported()
			l.recordPong(nonce, time.Now())
		case wire.MsgSizeProbeHello:
			if !l.receiveSizeProbeHello(raw) {
				return
			}
		case wire.MsgSizeProbe:
			if !l.answerSizeProbe(raw) {
				return
			}
		case wire.MsgSizeProbeReply:
			if !l.receiveSizeProbeReply(raw, time.Now()) {
				return
			}
		default:
			return
		}
	}
}

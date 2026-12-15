package link

import (
	"errors"
	"io"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func isGracefulPeerClose(err error) bool {
	if errors.Is(err, io.EOF) {
		return true
	}
	var closed PeerClosedError
	return errors.As(err, &closed)
}

func (l *Link) readLoop() {
	var ownedPending []*packetbuf.Buffer
	var current *packetbuf.Buffer
	var ready [packetbuf.BatchSize]*packetbuf.Buffer
	count := 0
	cleanPeerClose := false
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
	defer func() {
		l.markPeerClosed()
		if !cleanPeerClose {
			l.stop()
		}
	}()
	for {
		current.Release()
		current = nil
		if len(ownedPending) == 0 {
			flush()
			var err error
			ownedPending, err = l.channel.ReceiveOwnedBatch(l.ctx)
			if err != nil || len(ownedPending) == 0 {
				if isGracefulPeerClose(err) {
					l.markPeerClosed()
					if !l.draining.Load() {
						l.failed()
					}
					cleanPeerClose = true
				}
				return
			}
			l.received.Store(time.Now().UnixNano())
		}
		current, ownedPending[0] = ownedPending[0], nil
		ownedPending = ownedPending[1:]
		raw := current.Data
		if len(raw) == 0 {
			return
		}
		switch raw[0] {
		case wire.MsgHello:
			// A UDP initiator repeats HELLO until HELLO_ACK arrives.
			if l.options.HelloAck == nil {
				return
			}
			select {
			case l.control <- l.options.HelloAck:
			default:
			}
		case wire.MsgHelloAck:
			if l.options.Accepted {
				return
			}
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
			nonce, lastPong, err := wire.ParsePing(raw)
			if err != nil {
				return
			}
			if !l.receivePing(nonce, lastPong, time.Now()) || l.draining.Load() {
				continue
			}
			response := wire.AppendPong(make([]byte, 0, wire.PongSize), nonce)
			select {
			case l.control <- response:
			case <-l.ctx.Done():
				return
			default:
			}
		case wire.MsgPrepare, wire.MsgAccept, wire.MsgCommit, wire.MsgConfirm:
			s, err := wire.ParseSelection(raw)
			if err != nil {
				return
			}
			message := Selection{kind: s.Kind, term: s.Term, sequence: s.Sequence}
			select {
			case l.selection <- message:
			default:
			}
		case wire.MsgPong:
			nonce, err := wire.ParsePong(raw)
			if err != nil {
				return
			}
			l.recordPong(nonce, time.Now())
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

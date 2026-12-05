package link

import (
	"context"
	"errors"
	"net"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func (l *Link) Send(ctx context.Context, frame []byte) error {
	return l.SendBatch(ctx, [][]byte{frame})
}

// SendBatch copies and publishes a burst under one lock, preventing the writer
// from breaking a producer's burst into tiny batches. Capacity remains packets.
func (l *Link) SendBatch(ctx context.Context, frames [][]byte) error {
	return l.enqueue(ctx, frames, nil)
}

// SendOwnedBatch consumes every buffer, including on cancellation or overflow.
func (l *Link) SendOwnedBatch(ctx context.Context, buffers []*packetbuf.Buffer) error {
	if len(buffers) > 128 {
		packetbuf.ReleaseAll(buffers)
		return errors.New("invalid overlay batch size")
	}
	var frames [128][]byte
	for i, b := range buffers {
		if b != nil {
			frames[i] = b.Data
		}
	}
	return l.enqueue(ctx, frames[:len(buffers)], buffers)
}

func (l *Link) enqueue(ctx context.Context, frames [][]byte, owners []*packetbuf.Buffer) error {
	accepted, consumed := 0, 0
	defer func() {
		if owners != nil {
			packetbuf.ReleaseAll(owners[consumed:])
		}
	}()
	if len(frames) == 0 || len(frames) > 128 {
		return errors.New("invalid overlay batch size")
	}
	for _, frame := range frames {
		if len(frame) <= wire.OverlayHeaderSize || len(frame) > wire.MaxOverlayFrame {
			return errors.New("invalid overlay frame size")
		}
	}
	l.queueMu.Lock()
	defer l.queueMu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.ctx.Err() != nil {
		return net.ErrClosed
	}
	generation := l.dataGeneration.Load()
	if generation%2 == 0 {
		return ErrUnavailable
	}
	limit := min(len(frames), len(l.data)-l.dataCount)
	tcpBacked := l.tcpBacked()
	for i, frame := range frames[:limit] {
		size := len(frame) + 1
		if wire.OverlayKind(frame) == wire.OverlayIP {
			size = len(frame) - wire.OverlayHeaderSize + 2
		}
		if tcpBacked && l.dataBytes+size > tcpQueueBytes {
			break
		}
		var buffer *packetbuf.Buffer
		if wire.OverlayKind(frame) == wire.OverlayIP {
			buffer = ipFrame(frame, owners, i)
		} else if owners != nil && owners[i].PrependByte(wire.MsgData) {
			buffer = owners[i]
		} else {
			buffer = packetbuf.Get(len(frame) + 1)
			buffer.Data[0] = wire.MsgData
			copy(buffer.Data[1:], frame)
			if owners != nil {
				owners[i].Release()
			}
		}
		l.data[(l.dataHead+l.dataCount)%len(l.data)] = queuedPacket{generation: generation, raw: buffer.Data, buffer: buffer}
		l.dataCount++
		l.dataBytes += len(buffer.Data)
		accepted, consumed = accepted+1, i+1
	}
	if l.dataCount > 0 {
		l.notifyData()
	}
	if accepted != len(frames) {
		l.dropped.Add(uint64(len(frames) - accepted))
		return ErrQueueFull
	}
	return nil
}

// SendEarly sends overlay frames as a Link would, on a dialed QUIC
// connection whose handshake has not completed: they go in 0-RTT packets.
// It takes the frames' buffers.
func SendEarly(ctx context.Context, q *carrier.QUIC, frames []*packetbuf.Buffer) error {
	defer packetbuf.ReleaseAll(frames)
	messages := make([][]byte, 0, len(frames))
	for i, buffer := range frames {
		frame := buffer.Data
		if len(frame) <= wire.OverlayHeaderSize || len(frame) > wire.MaxOverlayFrame {
			return errors.New("invalid overlay frame size")
		}
		if wire.OverlayKind(frame) == wire.OverlayIP {
			frames[i] = ipFrame(frame, frames, i)
			messages = append(messages, frames[i].Data)
			continue
		}
		messages = append(messages, append([]byte{wire.MsgData}, frame...))
	}
	return q.SendBatch(ctx, messages)
}

// ipFrame replaces the packet header with the two-byte IP message prefix, in
// place for an owned buffer.
func ipFrame(frame []byte, owners []*packetbuf.Buffer, i int) *packetbuf.Buffer {
	if owners != nil {
		buffer := owners[i]
		buffer.Data[wire.OverlayHeaderSize-2] = wire.MsgIP
		buffer.Data[wire.OverlayHeaderSize-1] = wire.OverlayHopLimit(frame)
		buffer.Data = buffer.Data[wire.OverlayHeaderSize-2:]
		return buffer
	}
	buffer := packetbuf.Get(len(frame) - wire.OverlayHeaderSize + 2)
	buffer.Data[0], buffer.Data[1] = wire.MsgIP, wire.OverlayHopLimit(frame)
	copy(buffer.Data[2:], frame[wire.OverlayHeaderSize:])
	return buffer
}

func (l *Link) tcpBacked() bool {
	return l.info.Transport == model.TCP || l.info.Transport == model.QUIC || l.info.Transport == model.WS || l.info.Transport == model.WSS
}

func (l *Link) notifyData() {
	select {
	case l.dataReady <- struct{}{}:
	default:
	}
}

// takeData is called with queueMu held, which also fences shutdown and enqueue.
func (l *Link) takeData() queuedPacket {
	data := l.data[l.dataHead]
	l.data[l.dataHead] = queuedPacket{}
	l.dataHead = (l.dataHead + 1) % len(l.data)
	l.dataCount--
	l.dataBytes -= len(data.raw)
	return data
}
func (l *Link) writeLoop() {
	batch, batching := l.channel.(carrier.BatchSender)
	var messages [packetbuf.BatchSize][]byte
	var owners [packetbuf.BatchSize]*packetbuf.Buffer
	limit := 1
	if batching {
		limit = len(messages)
	}
	// Alternate stream frames and packets when both are waiting.
	preferStreams := false
	defer l.wg.Done()
	defer func() {
		l.stop()
		packetbuf.ReleaseAll(owners[:])
		l.queueMu.Lock()
		defer l.queueMu.Unlock()
		for l.dataCount > 0 {
			l.takeData().buffer.Release()
		}
	}()
	for {
		count := 0
		// Control traffic has priority at every bounded batch boundary.
		select {
		case messages[0] = <-l.control:
			count = 1
		default:
		}
		if count == 0 {
			select {
			case <-l.hopAckWake:
				count = l.pullHopAcks(messages[:limit])
			default:
			}
		}
		if count == 0 {
			select {
			case messages[0] = <-l.linkStateOut:
				count = 1
			default:
			}
		}
		if count == 0 && preferStreams {
			select {
			case <-l.streamWake:
				count = l.pullStreams(messages[:limit], owners[:limit])
			default:
			}
		}
		if count == 0 {
			select {
			case <-l.ctx.Done():
				return
			case messages[0] = <-l.control:
				count = 1
			case <-l.hopAckWake:
				count = l.pullHopAcks(messages[:limit])
			case messages[0] = <-l.linkStateOut:
				count = 1
			case <-l.streamWake:
				count = l.pullStreams(messages[:limit], owners[:limit])
			case <-l.dataReady:
				l.queueMu.Lock()
				for l.dataCount > 0 && count < limit {
					data := l.takeData()
					if data.generation%2 == 0 || data.generation != l.dataGeneration.Load() {
						l.dropped.Add(1)
						data.buffer.Release()
						continue
					}
					messages[count], owners[count] = data.raw, data.buffer
					count++
				}
				if l.dataCount > 0 {
					l.notifyData()
				}
				l.queueMu.Unlock()
			}
		}
		if count == 0 {
			continue
		}
		preferStreams = len(messages[0]) == 0 || messages[0][0] != wire.MsgStream
		ctx, cancel := context.WithTimeout(l.ctx, l.options.WriteTimeout)
		var err error
		if batching {
			err = batch.SendBatch(ctx, messages[:count])
		} else {
			err = l.channel.Send(ctx, messages[0])
		}
		cancel()
		if err != nil {
			return
		}
		for i, raw := range messages[:count] {
			switch {
			case raw[0] == wire.MsgData, raw[0] == wire.MsgStream:
				l.tx.Add(uint64(len(raw) - 1))
			case raw[0] == wire.MsgIP:
				l.tx.Add(uint64(len(raw) - 2 + wire.OverlayHeaderSize))
			}
			messages[i] = nil
			owners[i].Release()
			owners[i] = nil
		}
	}
}

// streamBatch bounds the stream frames of one write, about the kernel's
// unsent backlog, so a heartbeat waits behind no more than that: on a Link
// that has just taken over a bulk transfer the TCP window is still small, and
// a heartbeat behind a whole batch could outlast the peer's timeout.
const streamBatch = 8

// pullStreams re-arms the wake signal when the handler may hold more frames,
// so packets and control messages still get their turn between batches.
func (l *Link) pullStreams(dst [][]byte, owners []*packetbuf.Buffer) int {
	if !l.streamsReady.Load() {
		return 0
	}
	dst, owners = dst[:min(len(dst), streamBatch)], owners[:min(len(owners), streamBatch)]
	count := l.options.Streams.PullStream(l, dst, owners)
	if count == len(dst) {
		l.WakeStreams()
	}
	return count
}

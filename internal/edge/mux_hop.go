package edge

import (
	"context"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

var _ hop.Hop = (*muxStream)(nil)

// muxStream is a stream over an Edge's Links, carried in mux frames.
type muxStream struct {
	m       *mux
	id      uint64
	ctx     context.Context
	cancel  context.CancelFunc
	writeMu sync.Mutex
	rx, tx  atomic.Uint64

	// Guarded by m.mu.
	sendNext    uint64
	peerLimit   uint64
	acked       uint64
	frames      []muxFrame
	unsent      int
	queued      int // bytes of frames[unsent:], counted in the mux's queued
	writeClosed bool
	finOffset   uint64

	recv        []recvChunk
	recvBytes   int
	received    uint64
	ackReceived uint64
	consumed    uint64
	ackConsumed uint64 // consumed as the last acknowledgement stated
	advertised  uint64
	ackDue      bool
	// peerKnows is set once the peer has this stream: it opened it, it sent
	// on it, or this side sent it a data frame. An acknowledgement before
	// then would reach a peer without the stream and be lost.
	peerKnows bool
	// The receive window; see windowLocked. hold is what this hop's end
	// holds of the connection from earlier hops. relay is the stream a relay
	// sends what this one receives on, and upstream the stream relaying to
	// this one, which credit, peerLimit-sendNext, lets send.
	hold     uint64
	recvMark uint64 // consumed when it became an end's: the chain handshake
	// pending is set on a stream the peer opened until it is an end's
	// (DeliverLocal) or a relay's (Pass): only then is it known how much it
	// may hold, so until then it lets its sender send the initial window.
	pending  bool
	relay    *muxStream
	upstream *muxStream
	credit   atomic.Uint64
	// Acknowledgements state taken, and the peer's state peerConsumed; see
	// takenLocked.
	peerConsumed uint64
	finRecv      bool
	finAt        uint64

	closed   bool
	err      error
	sendWake chan struct{}
	readWake chan struct{}

	dlMu      sync.Mutex
	readTimer *time.Timer
	readExp   chan struct{}
	readChg   chan struct{}
	writeTmr  *time.Timer
	writeExp  chan struct{}
	writeChg  chan struct{}

	// A TCP session hop; see hop.Hop. Its session offsets count from
	// sendStart at this stream's offset sendMark.
	session       bool
	sendStart     uint64
	sendMark      uint64
	local         bool   // the far end infers delivery from what this end consumed
	delivered     uint64 // reported in acknowledgements unless local
	ackDelivered  uint64
	explicitPeer  bool
	peerDelivered uint64
	onDelivered   func()
	peerEnd       bool
	peerAborted   bool
	leftover      []byte
	keep          *hop.Keep
}

// reportDueLocked reports a session hop whose far end has not learned how far
// this end delivered: what it consumed if it delivers locally, else what the
// next hop reported. The far end keeps those bytes until it learns, so this
// is acknowledged even when it opens no window.
func (s *muxStream) reportDueLocked() bool {
	if s.local {
		return s.takenLocked() != s.ackConsumed
	}
	return s.delivered != s.ackDelivered
}

// windowLocked is the bytes past what s consumed that it lets its sender
// send: the mux's window, less what its end still holds from earlier hops,
// so an end holds one window of the connection at most. At a relay it is
// what the next hop lets the relay send on, so a relay holds only what is in
// flight and the window is the far end's.
func (s *muxStream) windowLocked() uint64 {
	switch {
	case s.relay != nil:
		return s.relay.credit.Load()
	case s.pending:
		return muxInitialWindow
	}
	return s.m.window - min(s.m.window, s.hold)
}

// takenLocked is the offset up to which the far end may drop what it keeps
// of this stream: an end's hop reports what it received, which the end owns
// from then on (see DeliverLocal); any other stream what its reader consumed.
func (s *muxStream) takenLocked() uint64 {
	if s.session && s.local {
		return s.received
	}
	return s.consumed
}

// creditLocked publishes what the peer lets s send, for a stream relaying to
// it.
func (s *muxStream) creditLocked() {
	s.credit.Store(s.peerLimit - min(s.peerLimit, s.sendNext))
}

// bufferedLocked counts n more received bytes waiting to be read.
func (s *muxStream) bufferedLocked(n int) {
	s.recvBytes += n
	if g := s.m.g; g != nil && g.manager != nil {
		g.manager.muxBuffered.Add(int64(n))
	}
}

// windowOpenedLocked asks for an acknowledgement when s's window opened past
// what it announced by enough to be worth one, and returns the Link to wake.
func (s *muxStream) windowOpenedLocked() *link.Link {
	window := s.windowLocked()
	if s.err != nil || s.consumed+window <= s.advertised || s.consumed+window-s.advertised < min(muxAckThreshold, max(1, window/4)) {
		return nil
	}
	s.ackDue = true
	s.m.enqueueLocked(s)
	return s.m.current
}

func (s *muxStream) ackFrameLocked() []byte {
	relay := s.session && !s.local
	received := s.received
	if s.finRecv {
		received++
	}
	limit := max(s.advertised, s.consumed+s.windowLocked())
	taken := s.takenLocked()
	raw := wire.AppendMuxAck(make([]byte, 0, wire.MuxSessionAckSize), s.id, wire.MuxAckFields{Received: received, Limit: limit, Consumed: taken, Delivered: s.delivered, Relay: relay})
	if relay {
		s.ackDelivered = s.delivered
	}
	s.advertised = max(s.advertised, limit)
	s.ackReceived = s.received
	s.ackConsumed = taken
	s.ackDue = false
	return raw
}

// frameBuilder lays out data frames in pooled buffers as bytes arrive, as
// peer.Stream's record builder does, taking a buffer only for bytes it holds.
// Each frame's buffer has one owner per holder: the stream until the frame is
// acknowledged, a session end's keep until the far end received it, and a
// Link while it
// sends the frame.
type frameBuilder struct {
	id     uint64
	offset uint64
	limit  int
	bytes  int
	frames []muxFrame
}

func newFrameBuilder(id, offset uint64, limit int) *frameBuilder {
	return &frameBuilder{id: id, offset: offset, limit: limit, frames: make([]muxFrame, 0, (limit+wire.MuxMaxData-1)/wire.MuxMaxData)}
}

// newBuilder returns a builder for s's data frames.
func (s *muxStream) newBuilder(offset uint64, limit int) *frameBuilder {
	return newFrameBuilder(s.id, offset, limit)
}

// space returns the last frame with room for more data, starting a frame
// when the last one is full, or nil when the credit is used up.
func (b *frameBuilder) space() *muxFrame {
	last := len(b.frames) - 1
	if last < 0 || len(b.frames[last].raw)-wire.MuxDataHeader == wire.MuxMaxData {
		if b.bytes >= b.limit {
			return nil
		}
		buf := packetbuf.Get(wire.MuxDataHeader + wire.MuxMaxData)
		// Pooled storage is not cleared: every header byte is written.
		raw := wire.AppendMuxData(buf.Data[:0], b.id, b.offset+uint64(b.bytes), 0)
		b.frames = append(b.frames, muxFrame{raw: raw, buf: buf})
		last++
	}
	return &b.frames[last]
}

func (b *frameBuilder) Write(data []byte) (int, error) {
	written := 0
	for len(data) > 0 && b.bytes < b.limit {
		frame := b.space()
		if frame == nil {
			break
		}
		n := min(len(data), b.limit-b.bytes, wire.MuxMaxData-(len(frame.raw)-wire.MuxDataHeader))
		frame.raw = append(frame.raw, data[:n]...)
		b.bytes += n
		written += n
		data = data[n:]
	}
	if len(data) > 0 {
		return written, io.ErrShortWrite
	}
	return written, nil
}

// Room is how many bytes Write takes now, for a source that must not read
// more than it can write.
func (b *frameBuilder) Room() int { return b.limit - b.bytes }

func (b *frameBuilder) finish() []muxFrame {
	offset := b.offset
	for i := range b.frames {
		raw := b.frames[i].raw
		offset += uint64(len(raw) - wire.MuxDataHeader)
		b.frames[i].end, b.frames[i].raw = offset, raw[:len(raw):len(raw)]
	}
	return b.frames
}

// release returns the buffers of frames that were not published.
func (b *frameBuilder) release() {
	for _, frame := range b.frames {
		frame.buf.Release()
	}
	b.frames = nil
}

// reserve waits for send credit and returns the next offset and how many
// bytes may follow it. Callers hold writeMu.
func (s *muxStream) SetReadDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	s.readExp = nil
	if !t.IsZero() {
		exp := make(chan struct{})
		s.readExp = exp
		if d := time.Until(t); d <= 0 {
			close(exp)
		} else {
			s.readTimer = time.AfterFunc(d, func() { close(exp) })
		}
	}
	if s.readChg != nil {
		close(s.readChg)
		s.readChg = nil
	}
	return nil
}

func (s *muxStream) SetWriteDeadline(t time.Time) error {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	if s.writeTmr != nil {
		s.writeTmr.Stop()
		s.writeTmr = nil
	}
	s.writeExp = nil
	if !t.IsZero() {
		exp := make(chan struct{})
		s.writeExp = exp
		if d := time.Until(t); d <= 0 {
			close(exp)
		} else {
			s.writeTmr = time.AfterFunc(d, func() { close(exp) })
		}
	}
	if s.writeChg != nil {
		close(s.writeChg)
		s.writeChg = nil
	}
	return nil
}

func (s *muxStream) readDeadlineChans() (exp, chg chan struct{}) {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	if s.readChg == nil {
		s.readChg = make(chan struct{})
	}
	return s.readExp, s.readChg
}

func (s *muxStream) writeDeadlineChans() (exp, chg chan struct{}) {
	s.dlMu.Lock()
	defer s.dlMu.Unlock()
	if s.writeChg == nil {
		s.writeChg = make(chan struct{})
	}
	return s.writeExp, s.writeChg
}

func (s *muxStream) reserve() (uint64, int, error) {
	m := s.m
	for {
		m.mu.Lock()
		if s.err != nil {
			err := s.err
			m.mu.Unlock()
			return 0, 0, err
		}
		if s.writeClosed {
			m.mu.Unlock()
			return 0, 0, io.ErrClosedPipe
		}
		available := s.peerLimit - s.sendNext
		start := s.sendNext
		drained, full := m.drained, m.fullLocked(s)
		if full {
			m.waiting++
		}
		m.mu.Unlock()
		if full {
			wExp, wChg := s.writeDeadlineChans()
			select {
			case <-drained:
			case <-wExp:
				return 0, 0, os.ErrDeadlineExceeded
			case <-wChg:
			case <-s.ctx.Done():
				return 0, 0, s.errOr(net.ErrClosed)
			}
			continue
		}
		if available > 0 {
			wExp, _ := s.writeDeadlineChans()
			select {
			case <-wExp:
				return 0, 0, os.ErrDeadlineExceeded
			default:
			}
			return start, int(min(available, muxBurst*wire.MuxMaxData)), nil
		}
		wExp, wChg := s.writeDeadlineChans()
		select {
		case <-s.sendWake:
		case <-wExp:
			return 0, 0, os.ErrDeadlineExceeded
		case <-wChg:
		case <-s.ctx.Done():
			return 0, 0, s.errOr(net.ErrClosed)
		}
	}
}

// publish queues frames built outside the lock; writers are serialized, so
// offsets stay contiguous while receivers and other streams proceed.
func (s *muxStream) publish(b *frameBuilder) error {
	m := s.m
	m.mu.Lock()
	if s.err != nil {
		err := s.err
		m.mu.Unlock()
		return err
	}
	frames := b.finish()
	for _, frame := range frames {
		m.queueLocked(s, len(frame.raw))
	}
	s.frames = append(s.frames, frames...)
	s.sendNext += uint64(b.bytes)
	s.creditLocked()
	if s.keep != nil {
		// Frames are immutable; the session end keeps their payloads until the
		// far end took them. Under the lock, a reset of this hop either
		// follows the bytes into the keep or fails this publish.
		for _, frame := range frames {
			s.keep.Add(frame.raw[wire.MuxDataHeader:], frame.buf, frame.at+wire.MuxDataHeader)
		}
	}
	m.enqueueLocked(s)
	l := m.current
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
	s.tx.Add(uint64(b.bytes))
	return nil
}

// payload copies what a builder holds, for a ReadFrom that could not send it.
func (b *frameBuilder) payload() []byte {
	out := make([]byte, 0, b.bytes)
	for _, frame := range b.frames {
		out = append(out, frame.raw[wire.MuxDataHeader:]...)
	}
	return out
}

// keptExclusive bounds how long WriteKept waits for a Link still sending a
// kept buffer's earlier frame before it copies the bytes instead.
const keptExclusive = time.Second

// WriteKept sends a session's kept bytes in the buffer that already holds
// them: their old frame header precedes them there, and is rewritten for this
// stream once only the keep and the caller own the buffer. It reports false
// when it cannot, and the caller copies the bytes.
func (s *muxStream) WriteKept(kept hop.Kept) (bool, error) {
	if kept.Owner == nil || kept.At < wire.MuxDataHeader || len(kept.Data) == 0 || len(kept.Data) > wire.MuxMaxData || kept.At+len(kept.Data) > len(kept.Owner.Data) {
		return false, nil
	}
	for deadline := time.Now().Add(keptExclusive); kept.Owner.Owners() > 2; time.Sleep(100 * time.Microsecond) {
		if time.Now().After(deadline) {
			return false, nil
		}
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	start, err := s.reserveAll(len(kept.Data))
	if err != nil {
		return false, err
	}
	at := kept.At - wire.MuxDataHeader
	raw := kept.Owner.Data[at : kept.At+len(kept.Data) : kept.At+len(kept.Data)]
	wire.AppendMuxData(raw[:0], s.id, start, 0)
	kept.Owner.Retain()
	b := &frameBuilder{id: s.id, offset: start, limit: len(kept.Data), bytes: len(kept.Data), frames: []muxFrame{{raw: raw, buf: kept.Owner, at: at}}}
	if err := s.publish(b); err != nil {
		b.release()
		return false, err
	}
	return true, nil
}

// reserveAll waits until n bytes of send credit are available.
func (s *muxStream) reserveAll(n int) (uint64, error) {
	for {
		start, limit, err := s.reserve()
		if err != nil || limit >= n {
			return start, err
		}
		m := s.m
		m.mu.Lock()
		short := s.peerLimit-s.sendNext < uint64(n)
		m.mu.Unlock()
		if !short {
			continue
		}
		select {
		case <-s.sendWake:
		case <-s.ctx.Done():
			return 0, s.errOr(net.ErrClosed)
		}
	}
}

func (s *muxStream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	written := 0
	for len(p) > 0 {
		start, limit, err := s.reserve()
		if err != nil {
			return written, err
		}
		b := s.newBuilder(start, min(len(p), limit))
		b.Write(p[:b.limit])
		if err := s.publish(b); err != nil {
			b.release()
			return written, err
		}
		written += b.bytes
		p = p[b.bytes:]
	}
	return written, nil
}

type muxWriterOnly struct{ io.Writer }

// ReadFrom lets the access TCP endpoint deliver bytes straight into frames,
// as peer.Stream does, saving the relay's intermediate copy.
func (s *muxStream) ReadFrom(src io.Reader) (int64, error) {
	reader, ok := src.(hop.ReaderInto)
	if !ok {
		return io.CopyBuffer(muxWriterOnly{s}, src, make([]byte, 64*1024))
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	var total int64
	for {
		start, limit, err := s.reserve()
		if err != nil {
			return total, err
		}
		b := s.newBuilder(start, limit)
		n, readErr := reader.ReadInto(b)
		if n > 0 {
			if err := s.publish(b); err != nil {
				// What was read from the access connection but not sent goes to
				// the session's next hop.
				s.m.mu.Lock()
				s.leftover = append(s.leftover, b.payload()...)
				s.m.mu.Unlock()
				b.release()
				return total, err
			}
			total += int64(n)
		}
		if readErr == io.EOF {
			return total, nil
		}
		if readErr != nil {
			return total, readErr
		}
		if n == 0 {
			return total, io.ErrNoProgress
		}
	}
}

func (s *muxStream) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	m := s.m
	m.mu.Lock()
	if s.err != nil || s.writeClosed {
		err := s.err
		m.mu.Unlock()
		return err
	}
	s.writeClosed, s.finOffset = true, s.sendNext
	flags := byte(wire.MuxFin)
	if s.session {
		flags |= wire.MuxEnd
	}
	raw := wire.AppendMuxData(make([]byte, 0, wire.MuxDataHeader), s.id, s.sendNext, flags)
	s.frames = append(s.frames, muxFrame{end: s.sendNext + 1, raw: raw})
	m.queueLocked(s, len(raw))
	m.enqueueLocked(s)
	l := m.current
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
	return nil
}

// Buffered reports bytes that Read returns without waiting, or 0.
func (s *muxStream) Buffered() int {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.recvBytes
}

// Received reports how many bytes of the connection the stream received:
// what it received past the chain handshake its end read before it took it.
func (s *muxStream) Received() uint64 {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.received - min(s.received, s.recvMark)
}

// Hold sets what the stream's end still holds of the connection from
// earlier hops, which the window leaves room for: as the end reads it, the
// window opens.
func (s *muxStream) Hold(n uint64) {
	m := s.m
	m.mu.Lock()
	s.hold = n
	l := s.windowOpenedLocked()
	if l == nil && n == 0 && s.err == nil && s.consumed+s.windowLocked() > s.advertised {
		// The last of it was read: the whole window opens at once.
		s.ackDue = true
		m.enqueueLocked(s)
		l = m.current
	}
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

// DropUnread drops what a failed stream received and was not read.
func (s *muxStream) DropUnread() {
	s.m.mu.Lock()
	if s.err != nil {
		s.dropUnreadLocked()
	}
	s.m.mu.Unlock()
}

func (s *muxStream) dropUnreadLocked() {
	for _, chunk := range s.recv {
		chunk.owner.Release()
	}
	s.recv = nil
	s.bufferedLocked(-s.recvBytes)
}

// relayCreditGrew tells a relay's stream that the hop it relays to may send
// more, which it passes on to its own sender.
func (s *muxStream) relayCreditGrew() {
	m := s.m
	m.mu.Lock()
	l := s.windowOpenedLocked()
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

// ReadWindow reports bytes that Read can return without waiting.
func (s *muxStream) ReadWindow() (int, error) {
	m := s.m
	for {
		m.mu.Lock()
		if s.recvBytes > 0 {
			n := s.recvBytes
			m.mu.Unlock()
			return n, nil
		}
		if s.finRecv && s.consumed == s.finAt {
			m.mu.Unlock()
			return 0, io.EOF
		}
		if s.err != nil {
			err := s.err
			m.mu.Unlock()
			return 0, err
		}
		m.mu.Unlock()
		rExp, rChg := s.readDeadlineChans()
		select {
		case <-s.readWake:
		case <-rExp:
			return 0, os.ErrDeadlineExceeded
		case <-rChg:
		case <-s.ctx.Done():
			return 0, s.errOr(net.ErrClosed)
		}
	}
}

func (s *muxStream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if _, err := s.ReadWindow(); err != nil {
		return 0, err
	}
	m := s.m
	m.mu.Lock()
	n := 0
	for n < len(p) && len(s.recv) > 0 {
		c := copy(p[n:], s.recv[0].data)
		n += c
		if c == len(s.recv[0].data) {
			s.recv[0].owner.Release()
			s.recv[0] = recvChunk{}
			s.recv = s.recv[1:]
		} else {
			s.recv[0].data = s.recv[0].data[c:]
		}
	}
	s.bufferedLocked(-n)
	m.mu.Unlock()
	s.consume(n)
	return n, nil
}

// consume counts n received bytes as read, opening the window by them.
func (s *muxStream) consume(n int) {
	m := s.m
	m.mu.Lock()
	s.consumed += uint64(n)
	var l *link.Link
	// A session hop that read up to its FIN acknowledges at once, whether or
	// not that opens its window: the far end finishes the session only when
	// it learns that everything was delivered.
	window := s.windowLocked()
	if (s.consumed+window > s.advertised && s.consumed+window-s.advertised >= min(muxAckThreshold, max(1, window/4)) ||
		s.recvBytes == 0 && (s.received != s.ackReceived || s.session && s.reportDueLocked()) ||
		s.session && s.finRecv && s.consumed == s.finAt && s.takenLocked() != s.ackConsumed) && s.err == nil {
		s.ackDue = true
		m.enqueueLocked(s)
		l = m.current
	}
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

// TakeChunk returns the next bytes received in one frame, without copying
// them, and the Link buffer holding them, which passes to the caller, or nil.
func (s *muxStream) TakeChunk() ([]byte, *packetbuf.Buffer, error) {
	if _, err := s.ReadWindow(); err != nil {
		return nil, nil, err
	}
	m := s.m
	m.mu.Lock()
	if len(s.recv) == 0 {
		m.mu.Unlock()
		return nil, nil, nil
	}
	c := s.recv[0]
	s.recv[0] = recvChunk{}
	s.recv = s.recv[1:]
	s.bufferedLocked(-len(c.data))
	m.mu.Unlock()
	s.consume(len(c.data))
	return c.data, c.owner, nil
}

// RelayTo sends what s receives on to, as a TCP session's relay does. A
// received frame leaves in the Link buffer it arrived in: to's header is
// written over the bytes before its payload, which held its own header. Bytes
// not in such a buffer are copied. s opens its window by what to queued, so
// the relay holds no more than its streams' windows. It returns at s's end;
// the caller ends to's direction.
func (s *muxStream) RelayTo(hop hop.Hop) (int64, error) {
	to, ok := hop.(*muxStream)
	if !ok {
		m := s.m
		var total int64
		for {
			if _, err := s.ReadWindow(); err != nil {
				if err == io.EOF {
					return total, nil
				}
				return total, err
			}
			m.mu.Lock()
			if len(s.recv) == 0 {
				m.mu.Unlock()
				continue
			}
			c := s.recv[0]
			s.recv[0] = recvChunk{}
			s.recv = s.recv[1:]
			s.bufferedLocked(-len(c.data))
			m.mu.Unlock()
			if len(c.data) == 0 {
				c.owner.Release()
				continue
			}
			_, writeErr := hop.Write(c.data)
			c.owner.Release()
			if m.g != nil && m.g.manager != nil {
				m.g.manager.relayCopied.Add(uint64(len(c.data)))
			}
			if writeErr != nil {
				return total, writeErr
			}
			s.consume(len(c.data))
			total += int64(len(c.data))
		}
	}
	s.Pass(to)
	to.writeMu.Lock()
	defer to.writeMu.Unlock()
	m := s.m
	var total int64
	for {
		if _, err := s.ReadWindow(); err != nil {
			if err == io.EOF {
				return total, nil
			}
			return total, err
		}
		// The chunk's owner passes to forward with it.
		m.mu.Lock()
		if len(s.recv) == 0 {
			m.mu.Unlock()
			continue
		}
		c := s.recv[0]
		s.recv[0] = recvChunk{}
		s.recv = s.recv[1:]
		s.bufferedLocked(-len(c.data))
		m.mu.Unlock()
		if err := to.forward(c.data, c.owner); err != nil {
			return total, err
		}
		s.consume(len(c.data))
		total += int64(len(c.data))
	}
}

// forward queues data, whose owner passes to it, as the stream's next bytes:
// in its own buffer under a header written in front of it when the buffer
// holds the wire.MuxDataHeader bytes before data, and copied otherwise. Callers
// hold writeMu.
func (s *muxStream) forward(data []byte, owner *packetbuf.Buffer) error {
	at, inPlace := bufferOffset(data, owner)
	if !inPlace || at < wire.MuxDataHeader || len(data) > wire.MuxMaxData {
		defer owner.Release()
		if m := s.m; m.g != nil && m.g.manager != nil {
			m.g.manager.relayCopied.Add(uint64(len(data)))
		}
		for len(data) > 0 {
			start, limit, err := s.reserve()
			if err != nil {
				return err
			}
			b := s.newBuilder(start, min(len(data), limit))
			b.Write(data[:b.limit])
			if err := s.publish(b); err != nil {
				b.release()
				return err
			}
			data = data[b.bytes:]
		}
		return nil
	}
	start, err := s.reserveAll(len(data))
	if err != nil {
		owner.Release()
		return err
	}
	end := at + len(data)
	raw := owner.Data[at-wire.MuxDataHeader : end : end]
	wire.AppendMuxData(raw[:0], s.id, start, 0)
	frames := [1]muxFrame{{raw: raw, buf: owner, at: at - wire.MuxDataHeader}}
	b := frameBuilder{id: s.id, offset: start, limit: len(data), bytes: len(data), frames: frames[:]}
	if err := s.publish(&b); err != nil {
		owner.Release()
		return err
	}
	if m := s.m; m.g != nil && m.g.manager != nil {
		m.g.manager.relayForwarded.Add(uint64(len(data)))
	}
	return nil
}

// bufferOffset reports where data starts in owner.Data, if data is a view of
// it.
func bufferOffset(data []byte, owner *packetbuf.Buffer) (int, bool) {
	if owner == nil || len(data) == 0 {
		return 0, false
	}
	at := cap(owner.Data) - cap(data)
	if at < 0 || at+len(data) > len(owner.Data) || &owner.Data[at] != &data[0] {
		return 0, false
	}
	return at, true
}

// Close ends the stream. After both directions finished it waits for the FIN
// acknowledgement in the background; otherwise the peer receives a reset.
func (s *muxStream) Close() error {
	m := s.m
	m.mu.Lock()
	if s.err == nil && !s.closed {
		s.closed = true
		if !(s.writeClosed && s.finRecv && s.consumed == s.finAt) {
			s.failLocked(net.ErrClosed)
			m.resetLocked(s.id)
		} else {
			if s.session && (s.consumed+s.windowLocked() > s.advertised || s.received != s.ackReceived || s.reportDueLocked()) {
				// The far end learns what this end delivered from this ACK.
				s.ackDue = true
				m.enqueueLocked(s)
			}
			s.finishLocked()
		}
	}
	l := m.current
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
	return nil
}

func (s *muxStream) Abort() {
	m := s.m
	m.mu.Lock()
	if s.err == nil {
		s.failLocked(errStreamReset)
		m.resetLocked(s.id)
	}
	l := m.current
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

func (s *muxStream) finishLocked() {
	// A session hop's last acknowledgement may carry the delivered end.
	if s.closed && s.writeClosed && s.acked > s.finOffset && !(s.session && s.ackDue) {
		s.failLocked(net.ErrClosed)
	}
}

func (s *muxStream) failLocked(err error) {
	if s.err != nil {
		return
	}
	s.err = err
	if s.queued != 0 {
		s.m.queueLocked(s, -s.queued)
	}
	for _, frame := range s.frames {
		frame.buf.Release()
	}
	s.frames = nil
	if !(s.session && s.local) {
		s.dropUnreadLocked()
	}
	// An end's hop keeps what it received: the far end was told it may drop
	// it, so the end reads it still, or drops it with DropUnread.
	s.ackDue = false
	delete(s.m.streams, s.id)
	s.m.endedLocked(s.id)
	s.cancel()
	s.dlMu.Lock()
	if s.readTimer != nil {
		s.readTimer.Stop()
		s.readTimer = nil
	}
	if s.writeTmr != nil {
		s.writeTmr.Stop()
		s.writeTmr = nil
	}
	s.dlMu.Unlock()
}

func (s *muxStream) errOr(fallback error) error {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	return fallback
}

// Bytes reports application bytes received and sent on this stream.
func (s *muxStream) Bytes() (rx, tx uint64) { return s.rx.Load(), s.tx.Load() }

// Begin starts a session hop's accounting: send is the session offset of the
// next byte written. See hop.Hop.
func (s *muxStream) Begin(send uint64) {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	s.session = true
	s.sendStart, s.sendMark = send, s.sendNext
}

// DeliverLocal makes acknowledgements imply the delivered offset: this end's
// reader delivers what it consumes, which they already report.
func (s *muxStream) DeliverLocal() {
	m := s.m
	m.mu.Lock()
	if !s.local {
		s.local, s.recvMark = true, s.consumed
	}
	s.pending = false
	l := s.windowOpenedLocked()
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

// Pass makes s a relay's: what it may receive is what dst may send on, so
// the relay holds only what is in flight and the far end's window is the
// chain's.
func (s *muxStream) Pass(dst hop.Hop) {
	to, ok := dst.(*muxStream)
	if !ok {
		return
	}
	to.m.mu.Lock()
	to.upstream = s
	to.creditLocked()
	to.m.mu.Unlock()
	m := s.m
	m.mu.Lock()
	s.relay, s.pending = to, false
	l := s.windowOpenedLocked()
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

// SetDelivered sets the offset this relay's acknowledgements report.
func (s *muxStream) SetDelivered(e uint64) {
	m := s.m
	m.mu.Lock()
	if e <= s.delivered || s.err != nil {
		m.mu.Unlock()
		return
	}
	s.delivered = e
	var l *link.Link
	// After its own input ended, the hop has nothing else to acknowledge, so
	// the end's delivery goes out at once.
	if e-s.ackDelivered >= muxAckThreshold || s.finRecv && s.consumed == s.finAt {
		s.ackDue = true
		m.enqueueLocked(s)
		l = m.current
	}
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

func (s *muxStream) PeerDelivered() uint64 {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.peerDeliveredLocked()
}

// peerDeliveredLocked is the far end's delivered offset: reported by a relay,
// or what the end itself consumed, one more once it took the end.
func (s *muxStream) peerDeliveredLocked() uint64 {
	if s.explicitPeer {
		return s.peerDelivered
	}
	consumed := s.peerConsumed
	if consumed < s.sendMark {
		return s.sendStart
	}
	e := s.sendStart + consumed - s.sendMark
	if s.writeClosed && s.acked > s.finOffset && consumed == s.finOffset {
		e++
	}
	return e
}

func (s *muxStream) PeerEnded() bool {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.writeClosed && s.peerDeliveredLocked() > s.sendStart+s.finOffset-s.sendMark
}

func (s *muxStream) Done() <-chan struct{} { return s.ctx.Done() }

// PathLostSince is when the Edge lost its last healthy Link, or zero while
// it has one.
func (s *muxStream) PathLostSince() time.Time {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	if s.m.current != nil && s.m.current.Healthy() {
		return time.Time{}
	}
	return s.m.lostSince
}

func (s *muxStream) OnDelivered(notify func()) {
	s.m.mu.Lock()
	s.onDelivered = notify
	s.m.mu.Unlock()
}

func (s *muxStream) SetRetention(k *hop.Keep) {
	s.m.mu.Lock()
	s.keep = k
	s.m.mu.Unlock()
}

func (s *muxStream) Leftover() []byte {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	left := s.leftover
	s.leftover = nil
	return left
}

// Ended reports, after Read returned io.EOF, that the FIN ended the session's
// direction.
func (s *muxStream) Ended() bool {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.peerEnd
}

// Aborted reports that the peer reset the session's connection.
func (s *muxStream) Aborted() bool {
	s.m.mu.Lock()
	defer s.m.mu.Unlock()
	return s.peerAborted
}

// AbortSession resets the hop as a reset of the session's connection.
func (s *muxStream) AbortSession() {
	m := s.m
	m.mu.Lock()
	if s.err == nil {
		s.failLocked(errStreamReset)
		m.resetKindLocked(s.id, true)
	}
	l := m.current
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

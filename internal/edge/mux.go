package edge

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Stream frames share an Edge's existing Links with packets. A stream belongs
// to the Edge, not to one Link: data carries byte offsets, the receiver
// acknowledges contiguous bytes, and unacknowledged frames are sent again when
// the Edge moves streams to another Link (failure, renewal or rekey).
const (
	// The receive buffer streams share on a Link whose kernel receive buffer
	// is unknown: one stream at 3 Gbit/s over 80 ms.
	muxWindow = 32 << 20
	// A stream's credit before its first acknowledgement.
	muxInitialWindow = 16 << 10
	// A stream that consumed nothing this long stopped: it keeps its
	// credit but no longer shares the Link's buffer.
	muxIdle         = time.Second
	muxAckThreshold = 256 << 10
	// Frames handed to one Link writer per stream before others get a turn.
	muxBurst = 16
	// Streams wait this long for an Edge to regain a stream-capable Link.
	muxLinkLoss = 30 * time.Second
	// A TCP session hop whose sent frames see no acknowledgement this long is
	// reset; the ingress rebuilds the session from what the egress delivered.
	muxStall = time.Second
	// Ended peer streams are remembered so frames sent again after a Link
	// change cannot start them a second time.
	muxTombstoneLifetime = 10 * time.Minute
	muxMaxTombstones     = 1 << 16
)

var errStreamReset = &streamError{syscall.ECONNRESET}

type streamError struct{ errno syscall.Errno }

func (e *streamError) Error() string { return "peer stream reset" }
func (e *streamError) Unwrap() error { return e.errno }

// recvChunk is received bytes and the Link buffer holding them, or nil.
type recvChunk struct {
	data  []byte
	owner *packetbuf.Buffer
}

type muxFrame struct {
	end uint64 // offset after this frame; a FIN occupies one virtual byte
	raw []byte
	buf *packetbuf.Buffer // pooled storage of a data frame, or nil
	at  int               // where raw starts in buf.Data
}

type mux struct {
	g             *Edge
	even          bool
	handler       func(*muxStream)
	mu            sync.Mutex
	ready         map[*link.Link]bool
	current       *link.Link
	next          uint64
	ended         map[uint64]time.Time
	lastPurge     time.Time
	streams       map[uint64]*muxStream
	pending       []*muxStream
	queuedStreams map[*muxStream]bool
	resets        []muxResetEntry
	lostSince     time.Time
	lastAck       time.Time
	closed        bool
	// queued is the bytes of frames waiting for the Link writer. Once it
	// reaches muxQueue a stream waits while it holds its share of that, so a
	// stream reads no further ahead of its Link than that and the rest waits
	// in its source, and a stream that starts later, such as a session sending
	// again on a new chain, is not queued behind another's backlog. Nothing is
	// queued past twice muxQueue. drained is closed when frames leave while
	// writers wait on it.
	queued  int
	waiting int
	drained chan struct{}
	// share is each stream's part of the current Link's kernel
	// receive buffer, split between the streams consuming; see shareLocked.
	// consuming and stalled are what the split counts: the streams consuming
	// and the credit stopped streams hold. minShare is the lowest share since
	// shareLocked last applied it to the stopped streams' windows.
	// receiveWindow replaces the Link's buffer in tests.
	defaultWindow uint64
	lastConsuming int64
	lastStalled   int64
	consuming     int
	stalled       uint64
	share         uint64
	minShare      uint64
	receiveWindow func() (int, bool)
}

// muxQueue bounds the frames an Edge holds for its Link writer: a few of its
// write batches.
const muxQueue = 2 << 20

func newMux(g *Edge, even bool, handler func(*muxStream)) *mux {
	defWin := uint64(muxWindow)
	if g != nil && g.manager != nil && g.manager.streamWindow > 0 {
		defWin = max(wire.MuxMaxData, g.manager.streamWindow)
	}
	m := &mux{g: g, even: even, handler: handler, ready: map[*link.Link]bool{}, streams: map[uint64]*muxStream{}, queuedStreams: map[*muxStream]bool{}, ended: map[uint64]time.Time{}, drained: make(chan struct{}), defaultWindow: defWin, share: defWin, minShare: defWin}
	// The peer's mux can outlive this Agent, retaining live stream IDs and
	// tombstones across Link reconnections. A fresh random counter origin
	// avoids deterministic reuse after an Agent restart or Edge recreation.
	var seed [8]byte
	for m.next == 0 {
		rand.Read(seed[:])
		m.next = binary.BigEndian.Uint64(seed[:]) &^ 1
		if !even {
			m.next |= 1
		}
	}
	return m
}

func (m *mux) peerStream(id uint64) bool { return (id%2 == 0) != m.even }

func (m *mux) endedLocked(id uint64) {
	if !m.peerStream(id) {
		return
	}
	now := time.Now()
	if len(m.ended) >= muxMaxTombstones || now.Sub(m.lastPurge) > muxTombstoneLifetime {
		m.lastPurge = now
		for k, at := range m.ended {
			if now.Sub(at) > muxTombstoneLifetime {
				delete(m.ended, k)
			}
		}
	}
	m.ended[id] = now
}

// Available reports whether new streams can start now. Existing streams keep
// waiting through a brief Link change instead.
func (m *mux) Available() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.closed && m.current != nil
}

func (m *mux) Open(ctx context.Context) (*muxStream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || m.current == nil {
		return nil, link.ErrUnavailable
	}
	if m.next == 0 {
		return nil, errors.New("edge stream IDs exhausted")
	}
	s := m.newStreamLocked(m.next)
	s.ackDue = true
	m.enqueueLocked(s)
	m.current.WakeStreams()
	if m.next > ^uint64(0)-2 {
		m.next = 0
	} else {
		m.next += 2
	}
	return s, nil
}

func (m *mux) newStreamLocked(id uint64) *muxStream {
	ctx, cancel := context.WithCancel(m.g.ctx)
	initial := uint64(muxInitialWindow)
	s := &muxStream{m: m, id: id, ctx: ctx, cancel: cancel, peerLimit: initial, advertised: initial, window: initial, fresh: true, sendWake: make(chan struct{}, 1), readWake: make(chan struct{}, 1)}
	m.streams[id] = s
	// It shares the Link's buffer from its first acknowledgement. Only the
	// count of streams consuming changes, so the split is redone without
	// visiting every stream.
	m.consuming++
	m.splitLocked()
	return s
}

func (m *mux) edgeActive() *link.Link {
	if m.g == nil || m.g.selector == nil {
		return nil
	}
	return m.g.selector.Active()
}

// preferredActiveLocked returns the Edge's active Link when it is healthy and
// ready for streams. It returns nil while the Edge is on a non-stream Link
// (such as UDP), mid-switch, or holding an unhealthy Link, and avoids pulling
// streams back onto an expiring Link once a fresh healthy Link is in use.
func (m *mux) preferredActiveLocked(active *link.Link) *link.Link {
	if active == nil || !m.ready[active] {
		return nil
	}
	select {
	case <-active.Done():
		return nil
	default:
	}
	if !active.Healthy() || active.RenewalDue() {
		return nil
	}
	return active
}

// StreamsReady is called once per Link, possibly with the Edge lock held.
// A Link only becomes current once Healthy() confirms liveness and size probes.
func (m *mux) StreamsReady(l *link.Link) {
	active := m.edgeActive()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.ready[l] = true
	var wake *link.Link
	if pref := m.preferredActiveLocked(active); pref != nil {
		if m.current != pref {
			m.switchLocked(pref)
			wake = pref
		}
	} else if l.Healthy() && (m.current == nil || !m.current.Healthy()) {
		m.switchLocked(l)
		wake = l
	}
	m.mu.Unlock()
	if wake != nil {
		wake.WakeStreams()
	}
	go func() {
		<-l.Done()
		m.linkDone(l)
	}()
}

// LinkHealthy is called when a stream-capable Link becomes healthy or recovers.
func (m *mux) LinkHealthy(l *link.Link) {
	active := m.edgeActive()
	m.mu.Lock()
	var wake *link.Link
	if !m.closed {
		if pref := m.preferredActiveLocked(active); pref != nil {
			if m.current != pref {
				m.switchLocked(pref)
				wake = pref
			}
		} else if m.ready[l] && l.Healthy() && (m.current == nil || !m.current.Healthy()) {
			m.switchLocked(l)
			wake = l
		}
	}
	m.mu.Unlock()
	if wake != nil {
		wake.WakeStreams()
	}
	if m.g != nil {
		m.g.wakeSchedule()
	}
}

func (m *mux) linkDone(l *link.Link) {
	active := m.edgeActive()
	m.mu.Lock()
	delete(m.ready, l)
	var next *link.Link
	if m.current == l {
		m.current = nil
		m.lastAck = time.Time{}
		if pref := m.preferredActiveLocked(active); pref != nil {
			m.switchLocked(pref)
			next = pref
		} else if next = m.bestLocked(); next != nil {
			m.switchLocked(next)
		} else {
			m.lostSince = time.Now()
		}
	}
	m.mu.Unlock()
	if next != nil {
		next.WakeStreams()
	}
}

func (m *mux) bestLocked() *link.Link {
	var best *link.Link
	for l := range m.ready {
		select {
		case <-l.Done():
			continue
		default:
		}
		if !l.Healthy() {
			continue
		}
		if best == nil || best.RenewalDue() && !l.RenewalDue() || best.RenewalDue() == l.RenewalDue() && l.Stats().RTTMillis < best.Stats().RTTMillis {
			best = l
		}
	}
	return best
}

// switchLocked resends every unacknowledged frame and the receive state of
// every stream on l. The receiver discards bytes it already has.
func (m *mux) switchLocked(l *link.Link) {
	m.current = l
	m.lostSince = time.Time{}
	m.lastAck = time.Time{}
	resent := 0
	for _, s := range m.streams {
		resent += s.unsent
		for _, frame := range s.frames[:s.unsent] {
			m.queueLocked(s, len(frame.raw))
		}
		s.unsent = 0
		s.ackDue = true
		// A stream this side opened that the peer never answered may not
		// have reached it: its first frame goes again, before the
		// acknowledgement.
		if !m.peerStream(s.id) && s.acked == 0 && s.received == 0 && !s.finRecv {
			s.peerKnows = false
		}
		m.enqueueLocked(s)
	}
	if m.g != nil && m.g.manager != nil {
		m.g.manager.muxResent.Add(uint64(resent))
	}
}

// streamCount reports the streams the mux carries.
func (m *mux) streamCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.streams)
}

// maintain runs on the Edge scheduler. Streams follow the Edge's active Link
// whenever it is healthy and stream-ready, and fall back immediately to another
// healthy Link if the active Link fails or cannot carry streams.
func (m *mux) maintain() {
	active := m.edgeActive()
	m.mu.Lock()
	var wake *link.Link
	if pref := m.preferredActiveLocked(active); pref != nil {
		if m.current != pref {
			m.switchLocked(pref)
			wake = pref
		}
	} else if m.current == nil || !m.current.Healthy() || m.current.RenewalDue() {
		if best := m.bestLocked(); best != nil && best != m.current && (m.current == nil || !m.current.Healthy() || !best.RenewalDue()) {
			m.switchLocked(best)
			wake = best
		}
	}
	var failed []*muxStream
	now := time.Now()
	for _, s := range m.streams {
		switch {
		case s.session:
			// A session rebuilds what a stalled hop holds instead of waiting.
			// While the current Link is actively acknowledging other streams in
			// order, queued frames on this stream are backpressured, not stalled.
			progress := s.progress
			if m.current != nil && m.lastAck.After(progress) {
				progress = m.lastAck
			}
			if len(s.frames) > 0 && now.Sub(progress) >= muxStall {
				failed = append(failed, s)
			}
		case m.current == nil && !m.lostSince.IsZero() && now.Sub(m.lostSince) >= muxLinkLoss:
			failed = append(failed, s)
		}
	}
	for _, s := range failed {
		s.failLocked(errStreamReset)
		if s.session {
			m.resetLocked(s.id)
			if m.g != nil && m.g.manager != nil {
				m.g.manager.stallResets.Add(1)
			}
		}
	}
	m.shareLocked()
	// ACK receipt independently of application consumption. Small messages
	// release retransmission storage even when the reader has stopped; only
	// consumed bytes increase the receive window. A session hop also reports
	// what it delivered.
	for _, s := range m.streams {
		if s.received != s.ackReceived || s.consumed+s.windowLocked() > s.advertised || s.session && s.reportDueLocked() {
			s.ackDue = true
			m.enqueueLocked(s)
			wake = m.current
		}
	}
	m.mu.Unlock()
	if wake != nil {
		wake.WakeStreams()
	}
}

// shareLocked splits the current Link's kernel receive buffer, which bounds
// what is in flight on the Link, between the streams consuming. A
// stream that stopped consuming keeps the credit it was given, as a connection
// whose reader stopped keeps its own buffer, and gets no more; it holds none
// of the Link's buffer, whose bytes it already took. On a Link whose buffer is
// unknown, each stream has muxWindow. It visits every stream, so it runs from
// maintain; opening and ending streams only change the counts.
func (m *mux) shareLocked() {
	m.consuming, m.stalled = 0, 0
	now := time.Now()
	for _, s := range m.streams {
		if s.fresh || s.consumed != s.lastConsumed {
			s.fresh, s.lastConsumed, s.consuming = false, s.consumed, now
		}
		idle := now.Sub(s.consuming) >= muxIdle
		if idle && !s.idle {
			// It keeps the window it had while consuming.
			s.window = m.consumingWindowLocked(s)
		}
		s.idle = idle
		if !idle {
			m.consuming++
			continue
		}
		committed := uint64(s.recvBytes)
		if s.advertised > s.consumed {
			committed = max(committed, s.advertised-s.consumed)
		}
		s.committed = committed
		m.stalled += committed
	}
	m.splitLocked()
	for _, s := range m.streams {
		if s.idle {
			s.window = min(s.window, m.minShare)
		}
	}
	m.minShare = m.share
}

// splitLocked sets share from the counts shareLocked keeps.
func (m *mux) splitLocked() {
	budget, known := 0, false
	if m.receiveWindow != nil {
		budget, known = m.receiveWindow()
	} else if m.current != nil {
		budget, known = m.current.ReceiveWindow()
	}
	defWin := m.defaultWindow
	if defWin == 0 {
		defWin = uint64(muxWindow)
	}
	eff := defWin
	if known {
		eff = uint64(budget)
		if defWin < uint64(muxWindow) && eff > defWin {
			eff = defWin
		}
	}
	divisor := int64(max(1, m.consuming))
	totalStalled := m.stalled
	if m.g != nil && m.g.manager != nil {
		manager := m.g.manager
		delta := int64(m.consuming) - m.lastConsuming
		m.lastConsuming = int64(m.consuming)
		muxTotal := manager.consumingStreams.Add(delta)
		sdelta := int64(m.stalled) - m.lastStalled
		m.lastStalled = int64(m.stalled)
		muxStalled := manager.stalledBytes.Add(sdelta)
		var qConsuming int64
		var qStalled uint64
		if manager.quicBudget != nil {
			manager.quicBudget.SetExternal(muxTotal, muxStalled)
			qConsuming, qStalled, _ = manager.quicBudget.Stats()
		}
		total := muxTotal + qConsuming
		if defWin < uint64(muxWindow) && total > divisor {
			divisor = total
		}
		if muxStalled > 0 {
			totalStalled = uint64(muxStalled) + qStalled
		} else {
			totalStalled = qStalled
		}
	}
	avail := eff
	if defWin < uint64(muxWindow) {
		if totalStalled >= avail {
			avail = 0
		} else {
			avail -= totalStalled
		}
	}
	share := max(wire.MuxMaxData, avail/uint64(divisor))
	if defWin < uint64(muxWindow) {
		share = max(uint64(muxInitialWindow), avail/uint64(divisor))
	}
	m.share = share
	m.minShare = min(m.minShare, share)
}

// boundedLocked reports whether the mux runs in memory-bounded mode, where
// a stream's credit grows only as its reader consumes.
func (m *mux) boundedLocked() bool {
	return m.defaultWindow > 0 && m.defaultWindow < uint64(muxWindow)
}

// consumingWindowLocked is the window of a stream that is consuming: its
// share, which in memory-bounded mode ramps with what the stream consumed, so
// newly opened or unread streams stay at muxInitialWindow until read.
func (m *mux) consumingWindowLocked(s *muxStream) uint64 {
	if m.boundedLocked() {
		return min(m.share, max(uint64(muxInitialWindow), s.consumed*2))
	}
	return m.share
}

func (m *mux) close() {
	m.mu.Lock()
	m.closed = true
	if m.g != nil && m.g.manager != nil {
		manager := m.g.manager
		if m.lastConsuming != 0 {
			manager.consumingStreams.Add(-m.lastConsuming)
			m.lastConsuming = 0
		}
		if m.lastStalled != 0 {
			manager.stalledBytes.Add(-m.lastStalled)
			m.lastStalled = 0
		}
		if manager.quicBudget != nil {
			manager.quicBudget.SetExternal(manager.consumingStreams.Load(), manager.stalledBytes.Load())
		}
	}
	for _, s := range m.streams {
		s.failLocked(net.ErrClosed)
	}
	m.mu.Unlock()
}

// queueLocked adds n bytes of frames waiting for the Link writer to s and to
// the Edge, or removes them when n is negative.
func (m *mux) queueLocked(s *muxStream, n int) {
	s.queued += n
	m.queued += n
	if n < 0 && m.waiting > 0 {
		close(m.drained)
		m.drained = make(chan struct{})
		m.waiting = 0
	}
}

// fullLocked reports whether s waits for the Link writer before queueing more.
func (m *mux) fullLocked(s *muxStream) bool {
	if m.queued < muxQueue {
		return false
	}
	return m.queued >= 2*muxQueue || s.queued >= muxQueue/max(1, len(m.queuedStreams))
}

func (m *mux) enqueueLocked(s *muxStream) {
	if !m.queuedStreams[s] {
		m.queuedStreams[s] = true
		m.pending = append(m.pending, s)
	}
}

func (m *mux) wake() {
	m.mu.Lock()
	l := m.current
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
}

type muxResetEntry struct {
	id    uint64
	abort bool // the reset resets a TCP session's connection
}

func (m *mux) resetLocked(id uint64) { m.resetKindLocked(id, false) }

func (m *mux) resetKindLocked(id uint64, abort bool) {
	if len(m.resets) < 1024 {
		m.resets = append(m.resets, muxResetEntry{id, abort})
	}
}

func frameHeader(raw []byte, kind byte, id uint64) {
	raw[0] = wire.MsgStream
	raw[1] = kind
	binary.BigEndian.PutUint64(raw[2:10], id)
}

// PullStream hands the Link writer immutable frames. Frames stay referenced by
// their stream until acknowledged, so a later Link can send them again; the
// writer owns a data frame's buffer in owners until it has sent the frame.
func (m *mux) PullStream(l *link.Link, dst [][]byte, owners []*packetbuf.Buffer) int {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l != m.current {
		return 0
	}
	n := 0
	for n < len(dst) && len(m.resets) > 0 {
		reset := m.resets[0]
		raw := make([]byte, wire.MuxHeader, wire.MuxResetSize)
		frameHeader(raw, wire.MuxReset, reset.id)
		if reset.abort {
			raw = append(raw, 1)
		}
		m.resets = m.resets[1:]
		dst[n], owners[n] = raw, nil
		n++
	}
	for n < len(dst) && len(m.pending) > 0 {
		s := m.pending[0]
		m.pending[0] = nil
		m.pending = m.pending[1:]
		ack := func() {
			dst[n], owners[n] = s.ackFrameLocked(), nil
			n++
			if s.session {
				s.finishLocked()
			}
		}
		if s.ackDue && s.peerKnows {
			ack()
		}
		for burst := 0; burst < muxBurst && n < len(dst) && s.unsent < len(s.frames); burst++ {
			frame := s.frames[s.unsent]
			frame.buf.Retain()
			dst[n], owners[n] = frame.raw, frame.buf
			m.queueLocked(s, -len(frame.raw))
			s.unsent++
			n++
			// Frames of one Link arrive in order: an acknowledgement after this
			// frame finds the stream at the peer.
			s.peerKnows = true
		}
		if s.ackDue && s.peerKnows && n < len(dst) {
			ack()
		}
		if s.ackDue && s.peerKnows || s.unsent < len(s.frames) {
			m.pending = append(m.pending, s)
		} else {
			delete(m.queuedStreams, s)
		}
	}
	return n
}

// ReceiveStream keeps received data in the Link's buffer as one of its owners,
// or copies it when raw is not pooled: the Link reuses raw after returning.
func (m *mux) ReceiveStream(l *link.Link, raw []byte, owner *packetbuf.Buffer) bool {
	if len(raw) < wire.MuxHeader-1 {
		return false
	}
	kind, id := raw[0], binary.BigEndian.Uint64(raw[1:9])
	if id == 0 {
		return false
	}
	switch kind {
	case wire.MuxData:
		if len(raw) < wire.MuxDataHeader-1 {
			return false
		}
		return m.receiveData(id, binary.BigEndian.Uint64(raw[9:17]), raw[17], raw[18:], owner)
	case wire.MuxAck:
		switch len(raw) {
		case wire.MuxAckSize - 1:
			m.receiveAck(id, binary.BigEndian.Uint64(raw[9:17]), binary.BigEndian.Uint64(raw[17:25]), binary.BigEndian.Uint64(raw[25:33]), 0, false)
		case wire.MuxSessionAckSize - 1:
			m.receiveAck(id, binary.BigEndian.Uint64(raw[9:17]), binary.BigEndian.Uint64(raw[17:25]), binary.BigEndian.Uint64(raw[25:33]), binary.BigEndian.Uint64(raw[33:41]), true)
		default:
			return false
		}
		return true
	case wire.MuxReset:
		if len(raw) != wire.MuxHeader-1 && (len(raw) != wire.MuxResetSize-1 || raw[9] != 1) {
			return false
		}
		m.mu.Lock()
		if s := m.streams[id]; s != nil {
			s.peerAborted = len(raw) == wire.MuxResetSize-1
			s.failLocked(errStreamReset)
		}
		m.mu.Unlock()
		return true
	default:
		return false
	}
}

// receiveData keeps received bytes in the Link's buffer when owner is not nil,
// as an owner until they are read, and copies them otherwise.
func (m *mux) receiveData(id, offset uint64, flags byte, data []byte, owner *packetbuf.Buffer) bool {
	if flags&^(wire.MuxFin|wire.MuxEnd) != 0 || flags&wire.MuxEnd != 0 && flags&wire.MuxFin == 0 || flags&wire.MuxFin != 0 && len(data) != 0 {
		return false
	}
	m.mu.Lock()
	s := m.streams[id]
	accepted := false
	if s == nil {
		if m.closed {
			m.mu.Unlock()
			return true
		}
		_, ended := m.ended[id]
		if !m.peerStream(id) || ended || offset != 0 {
			// A stream that already ended, or one this Edge cannot take.
			m.resetLocked(id)
			m.endedLocked(id)
			l := m.current
			m.mu.Unlock()
			if l != nil {
				l.WakeStreams()
			}
			return true
		}
		s = m.newStreamLocked(id)
		accepted = true
	}
	s.peerKnows = true
	if s.err != nil {
		m.mu.Unlock()
		return true
	}
	end := offset + uint64(len(data))
	if end > max(s.advertised, s.consumed+s.windowLocked()) || s.finRecv && end > s.finAt {
		s.failLocked(errStreamReset)
		m.resetLocked(id)
		m.mu.Unlock()
		m.wake()
		return true
	}
	// Frames arrive in order on one Link; after a Link change the sender starts
	// again at our acknowledged offset, so only duplicates precede received.
	if offset <= s.received && end > s.received {
		chunk := data[s.received-offset:]
		if owner != nil {
			owner.Retain()
		} else {
			chunk = append([]byte(nil), chunk...)
		}
		s.recv = append(s.recv, recvChunk{chunk, owner})
		s.recvBytes += len(chunk)
		s.received = end
		s.rx.Add(uint64(len(chunk)))
		signal(s.readWake)
	}
	if flags&wire.MuxFin != 0 && offset == s.received && !s.finRecv {
		s.finRecv, s.finAt, s.peerEnd = true, offset, flags&wire.MuxEnd != 0
		s.ackDue = true
		m.enqueueLocked(s)
		signal(s.readWake)
	}
	var l *link.Link
	if s.ackDue {
		l = m.current
	}
	m.mu.Unlock()
	if l != nil {
		l.WakeStreams()
	}
	if accepted {
		m.handler(s)
	}
	return true
}

// receiveAck takes an acknowledgement, which states what the receiver
// consumed.
func (m *mux) receiveAck(id, received, limit, consumed, delivered uint64, explicit bool) {
	m.mu.Lock()
	s := m.streams[id]
	if s == nil || s.err != nil {
		m.mu.Unlock()
		return
	}
	before := s.peerDeliveredLocked()
	wake := !s.peerKnows && s.ackDue
	s.peerKnows = true
	if wake {
		m.enqueueLocked(s)
	}
	s.peerConsumed = max(s.peerConsumed, consumed)
	if explicit {
		s.explicitPeer = true
		s.peerDelivered = max(s.peerDelivered, delivered)
	}
	if received > s.acked {
		now := time.Now()
		s.progress = now
		if m.current != nil {
			m.lastAck = now
		}
		s.acked = received
		drop := 0
		for drop < len(s.frames) && s.frames[drop].end <= received {
			if drop >= s.unsent {
				m.queueLocked(s, -len(s.frames[drop].raw)) // acknowledged before this Link sent it
			}
			s.frames[drop].buf.Release()
			s.frames[drop] = muxFrame{}
			drop++
		}
		if drop == len(s.frames) {
			// Every frame was acknowledged: the next ones reuse the storage
			// from its start instead of growing past its end.
			s.frames = s.frames[:0]
		} else {
			s.frames = s.frames[drop:]
		}
		s.unsent = max(0, s.unsent-drop)
	}
	if limit > s.peerLimit {
		s.peerLimit = limit
		signal(s.sendWake)
	}
	s.finishLocked()
	notify := s.onDelivered
	changed := s.session && s.peerDeliveredLocked() != before
	m.mu.Unlock()
	if wake {
		m.wake()
	}
	if changed && notify != nil {
		notify()
	}
}

func signal(c chan struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}

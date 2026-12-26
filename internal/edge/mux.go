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
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Stream frames share an Edge's existing Links with packets. A stream belongs
// to the Edge, not to one Link: data carries byte offsets, the receiver
// acknowledges contiguous bytes, and unacknowledged frames are sent again when
// the Edge moves streams to another Link (failure, renewal or rekey).
const (
	// Every stream's receive window unless one is configured: one stream at
	// 3 Gbit/s over 80 ms. A Link whose kernel receive buffer is larger gives
	// its streams that instead, so one stream can fill it.
	muxWindow = 32 << 20
	// A stream's credit before its first acknowledgement.
	muxInitialWindow = 16 << 10
	muxAckThreshold  = 256 << 10
	// Frames handed to one Link writer per stream before others get a turn.
	muxBurst = 16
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
	// window is every stream's receive window; see refreshWindowLocked.
	// configured is the window the Agent configured, or zero. receiveWindow
	// replaces the Link's buffer in tests.
	configured    uint64
	window        uint64
	receiveWindow func() (int, bool)
}

// muxQueue bounds the frames an Edge holds for its Link writer: a few of its
// write batches.
const muxQueue = 2 << 20

func newMux(g *Edge, even bool, handler func(*muxStream)) *mux {
	m := &mux{g: g, even: even, handler: handler, ready: map[*link.Link]bool{}, streams: map[uint64]*muxStream{}, queuedStreams: map[*muxStream]bool{}, ended: map[uint64]time.Time{}, drained: make(chan struct{}), window: muxWindow}
	if g != nil && g.manager != nil && g.manager.streamWindow > 0 {
		m.configured = max(wire.MuxMaxData, g.manager.streamWindow)
		m.window = m.configured
	}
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

// endedLocked remembers a stream that ended, this end's or the peer's, so a
// late frame for it is told apart from one for a stream this mux never had.
func (m *mux) endedLocked(id uint64) {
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
	s := &muxStream{m: m, id: id, ctx: ctx, cancel: cancel, peerLimit: initial, advertised: initial, pending: m.peerStream(id), sendWake: make(chan struct{}, 1), readWake: make(chan struct{}, 1)}
	s.creditLocked()
	m.streams[id] = s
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
		if pref := m.preferredActiveLocked(active); pref != nil {
			m.switchLocked(pref)
			next = pref
		} else if next = m.bestLocked(); next != nil {
			m.switchLocked(next)
		} else if m.lostSince.IsZero() {
			// A Link held after it failed lost the path before it closed.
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
	m.refreshWindowLocked()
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

// linkLoss is how long streams wait for the Edge to regain a healthy
// stream-capable Link: the path loss lifetime of the Edge's Network.
func (m *mux) linkLoss() time.Duration {
	failover := model.DefaultFailoverTime
	if m.g != nil {
		if cfg := m.g.policy.Load(); cfg != nil {
			failover = cfg.failover
		}
	}
	return model.PathLossLifetime(failover)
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
	// The path is lost while the Edge has no healthy Link: none, or one held
	// after it failed, which carries nothing a probe would not see. Streams
	// that waited the path loss lifetime give up, as their ends do.
	if m.current != nil && m.current.Healthy() {
		m.lostSince = time.Time{}
	} else if m.lostSince.IsZero() {
		m.lostSince = now
	}
	if !m.lostSince.IsZero() && now.Sub(m.lostSince) >= m.linkLoss() {
		for _, s := range m.streams {
			failed = append(failed, s)
		}
	}
	for _, s := range failed {
		s.failLocked(errStreamReset)
	}
	m.refreshWindowLocked()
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

// refreshWindowLocked sets every stream's receive window: the configured
// one, else muxWindow, or the current Link's kernel receive buffer when that
// is larger, as that Link's TCP tunes it. The window bounds what a stream
// whose reader stopped leaves buffered here, as a connection's own buffer
// does; streams do not split it, since what they have in flight together is
// bounded by the Link's TCP, and the Link writer takes turns between them.
// A window never shrinks what a stream was already given.
func (m *mux) refreshWindowLocked() {
	if m.configured > 0 {
		m.window = m.configured
		return
	}
	budget, known := 0, false
	if m.receiveWindow != nil {
		budget, known = m.receiveWindow()
	} else if m.current != nil {
		budget, known = m.current.ReceiveWindow()
	}
	m.window = muxWindow
	if known && budget > muxWindow {
		m.window = uint64(budget)
	}
}

// idle reports that no Link writer has anything to pull.
func (m *mux) idle() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.current == nil || len(m.resets) == 0 && len(m.pending) == 0
}

func (m *mux) close() {
	m.mu.Lock()
	m.closed = true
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

// muxResets bounds the resets waiting for the Link writer.
const muxResets = 1024

type muxResetEntry struct {
	id    uint64
	abort bool // the reset resets a TCP session's connection
}

func (m *mux) resetLocked(id uint64) { m.resetKindLocked(id, false) }

func (m *mux) resetKindLocked(id uint64, abort bool) {
	if len(m.resets) < muxResets {
		m.resets = append(m.resets, muxResetEntry{id, abort})
	}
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
		raw := wire.AppendMuxReset(make([]byte, 0, wire.MuxResetSize), reset.id, reset.abort)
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
		// A frame kind a later version added; see wire.FeatureTolerant.
		return true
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
		s.bufferedLocked(len(chunk))
		s.received = end
		s.rx.Add(uint64(len(chunk)))
		// The sender drops what this end reports received, so it learns
		// promptly even while nothing is read.
		if len(data) < wire.MuxMaxData || s.received-s.ackReceived >= muxAckThreshold {
			s.ackDue = true
			m.enqueueLocked(s)
		}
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
	if s == nil {
		if _, ended := m.ended[id]; ended || m.closed {
			m.mu.Unlock()
			return
		}
		// The peer holds a stream this mux never had, as when this Agent
		// restarted while the peer's Link came back before its streams
		// waited out the path loss: tell it the stream is gone.
		m.resetLocked(id)
		m.endedLocked(id)
		l := m.current
		m.mu.Unlock()
		if l != nil {
			l.WakeStreams()
		}
		return
	}
	if s.err != nil {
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
	var upstream *muxStream
	if limit > s.peerLimit {
		s.peerLimit = limit
		s.creditLocked()
		// Under the lock Pass sets it with: a Pass that comes later reads the
		// credit stored here.
		upstream = s.upstream
		signal(s.sendWake)
	}
	s.finishLocked()
	notify := s.onDelivered
	changed := s.session && s.peerDeliveredLocked() != before
	m.mu.Unlock()
	if wake {
		m.wake()
	}
	if upstream != nil {
		upstream.relayCreditGrew()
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

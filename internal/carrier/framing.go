package carrier

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/sockets"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Stream is a reliable byte stream, such as a TCP connection, that carries
// Links in legacy or negotiated compact frames. A direct connection carries one
// Link and reads only when that Link reads, so a slow reader slows the peer
// through the kernel's TCP window. A shared connection (a hole-punched one)
// carries several Links; a reader goroutine hands each frame to its Link's
// queue and never blocks, and the Links bound what they send with credit.
type Stream struct {
	aliases      [1024]uint32
	negotiated   chan struct{}
	enabled      bool // protected by mu
	readCompact  bool // protected by the single reader
	writeCompact bool // protected by sendMu
	conn         net.Conn
	shared       atomic.Bool
	reader       *bufio.Reader
	readMu       sync.Mutex
	sendMu       sync.Mutex
	writeBuffers func(net.Buffers) (int64, error)

	mu      sync.Mutex
	links   map[uint32]*StreamLink
	retired map[uint32]bool
	accept  chan *StreamLink
	done    chan struct{}
	once    sync.Once
}

// sharedQueueBytes bounds the frame bodies a Link queues on a shared
// Stream: its initial 256 KiB credit window (grown via SetQueueLimit when
// larger credit is granted) plus room for exempt control messages.
const (
	sharedQueueSlack = 16 * 64
	sharedQueueBytes = 256<<10 + sharedQueueSlack
)

// streamQueueFrames holds a full credit window of small sealed frames and
// accommodates enlarged dynamic credit windows on shared connections.
const streamQueueFrames = max(sharedQueueBytes/(wire.TagSize+1), 32768)

var errStreamClosed = errors.New("stream closed")

// ErrCreditOverrun ends a Link on a shared Stream whose peer sent past the
// credit it was given.
var ErrCreditOverrun = errors.New("peer sent past its credit")

// NewStream carries Links over conn; shared is for a connection that several
// Links share.
func NewStream(conn net.Conn, shared bool) *Stream {
	s := &Stream{negotiated: make(chan struct{}), conn: conn, reader: bufio.NewReaderSize(conn, 64<<10), links: map[uint32]*StreamLink{}, retired: map[uint32]bool{}, accept: make(chan *StreamLink, 16), done: make(chan struct{})}
	if tcp, ok := sockets.TCPSocket(conn); ok {
		s.writeBuffers = func(parts net.Buffers) (int64, error) { return parts.WriteTo(tcp) }
	} else if writer, ok := conn.(buffersWriter); ok {
		s.writeBuffers = writer.WriteBuffers
	}
	if shared {
		s.Share()
	}
	return s
}

// Share makes a connection carry several Links: the Links that arrived
// direct learn from their first one's HELLO that it was hole-punched. No Link
// may be reading when it is called.
func (s *Stream) Share() {
	if !s.shared.Swap(true) {
		go s.dispatch()
	}
}

func (s *Stream) LocalAddr() net.Addr  { return s.conn.LocalAddr() }
func (s *Stream) RemoteAddr() net.Addr { return s.conn.RemoteAddr() }

// Done is closed once the connection failed or was closed.
func (s *Stream) Done() <-chan struct{} { return s.done }

// Links counts the open Links.
func (s *Stream) Links() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.links)
}

func (s *Stream) Close() error {
	s.once.Do(func() {
		close(s.done)
		s.conn.Close()
		s.mu.Lock()
		for _, l := range s.links {
			l.incoming.Close()
		}
		s.mu.Unlock()
	})
	return nil
}

// Open starts the Link with the opener's index.
func (s *Stream) Open(index uint32) (*StreamLink, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.done:
		return nil, errStreamClosed
	default:
	}
	if index == 0 || s.links[index] != nil || s.retired[index] || !s.shared.Load() && len(s.links)+len(s.retired) > 0 {
		return nil, errors.New("stream index in use")
	}
	return s.newLinkLocked(index), nil
}

func (s *Stream) newLinkLocked(index uint32) *StreamLink {
	l := &StreamLink{stream: s, index: index, incoming: packetbuf.NewQueue(streamQueueFrames)}
	l.queueLimit.Store(sharedQueueBytes)
	s.links[index] = l
	return l
}

// Accept returns the next Link the peer opened; its first frame is the
// peer's message 1.
func (s *Stream) Accept(ctx context.Context) (*StreamLink, error) {
	if !s.shared.Load() {
		return s.acceptDirect(ctx)
	}
	select {
	case l := <-s.accept:
		return l, nil
	case <-s.done:
		return nil, errStreamClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// acceptDirect reads the first frame of a direct connection's only Link.
func (s *Stream) acceptDirect(ctx context.Context) (*StreamLink, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	frames, err := s.readFrames(ctx, 1)
	if err != nil {
		return nil, err
	}
	index, _, _ := wire.ParseStreamHeader(frames[0].Data)
	s.mu.Lock()
	if len(s.links)+len(s.retired) > 0 {
		s.mu.Unlock()
		packetbuf.ReleaseAll(frames)
		return nil, errors.New("direct stream accepted twice")
	}
	l := s.newLinkLocked(index)
	s.mu.Unlock()
	l.first = frames[0]
	return l, nil
}

// dispatch reads a shared connection and queues each frame on its Link.
func (s *Stream) dispatch() {
	defer s.Close()
	for {
		frames, err := s.readFrames(context.Background(), packetbuf.BatchSize)
		if err != nil {
			return
		}
		for _, frame := range frames {
			s.deliver(frame)
		}
	}
}

func (s *Stream) deliver(frame *packetbuf.Buffer) {
	index := binary.BigEndian.Uint32(frame.Data)
	s.mu.Lock()
	l := s.links[index]
	if l == nil {
		if s.retired[index] {
			s.mu.Unlock()
			frame.Release()
			return
		}
		l = s.newLinkLocked(index)
		l.first = frame
		s.mu.Unlock()
		select {
		case s.accept <- l:
		default:
			l.Close()
		}
		return
	}
	s.mu.Unlock()
	body := int64(len(frame.Data) - wire.StreamHeaderSize)
	if l.queued.Add(body) > l.queueLimit.Load() {
		frame.Release()
		l.overrun.Store(true)
		l.Close()
		return
	}
	if l.incoming.Put([]*packetbuf.Buffer{frame}) != 0 {
		// Dropped, and released, by a closed or full queue: the Link's
		// ordered messages can no longer open.
		l.queued.Add(-body)
		l.Close()
	}
}

// readFrames reads at least one frame and then whatever whole frames are
// already buffered, up to limit. Each buffer holds a whole frame, header
// included. A malformed header fails the connection.
func (s *Stream) readFrames(ctx context.Context, limit int) (out []*packetbuf.Buffer, err error) {
	cleanup, err := deadline(ctx, s.conn.SetReadDeadline)
	if err != nil {
		return nil, err
	}
	defer cleanup()
	cleanEOF := false
	defer func() {
		if err != nil {
			packetbuf.ReleaseAll(out)
			out = nil
			if !cleanEOF {
				s.Close()
			}
		}
	}()
	for len(out) < limit {
		header, alias, size, peekErr := s.peekFrame(ctx, len(out) > 0)
		if peekErr != nil {
			err = ctxError(ctx, peekErr)
			cleanEOF = errors.Is(err, io.EOF) && !s.shared.Load()
			return out, err
		}
		if header < 0 {
			continue
		}
		if header == 0 || len(out) > 0 && s.reader.Buffered() < header+size {
			break
		}
		frame, readErr := s.readFrame(header, alias, size)
		if readErr != nil {
			return out, ctxError(ctx, readErr)
		}
		out = append(out, frame)
	}
	return out, nil
}

// write sends whole frames under the stream's write lock; a failed write
// fails the connection, since a partial frame cannot be resumed.
func (s *Stream) write(ctx context.Context, frames []byte) error {
	return s.writeMode(ctx, frames, false)
}

func (s *Stream) writeMode(ctx context.Context, frames []byte, compact bool) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	cleanup, err := deadline(ctx, s.conn.SetWriteDeadline)
	if err != nil {
		return err
	}
	defer cleanup()
	if err := ctxError(ctx, s.writeLocked(frames, compact)); err != nil {
		s.Close()
		return err
	}
	return nil
}

// writeParts sends whole frames given as parts, gathered by the kernel when
// it can.
func (s *Stream) writeParts(ctx context.Context, parts [][]byte) error {
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	cleanup, err := deadline(ctx, s.conn.SetWriteDeadline)
	if err != nil {
		return err
	}
	defer cleanup()
	size := 0
	for _, part := range parts {
		size += len(part)
	}
	if s.writeCompact {
		// Gather the fallback frames before inserting their escape prefixes.
		if err := s.writeLocked(bytes.Join(parts, nil), false); err != nil {
			s.Close()
			return err
		}
		return nil
	}
	if s.writeBuffers != nil {
		n, err := s.writeBuffers(net.Buffers(parts))
		if err == nil && n != int64(size) {
			err = io.ErrShortWrite
		}
		if err = ctxError(ctx, err); err != nil {
			s.Close()
		}
		return err
	}
	for _, part := range parts {
		if err := ctxError(ctx, writeFull(s.conn, part)); err != nil {
			s.Close()
			return err
		}
	}
	return nil
}

func (s *Stream) remove(l *StreamLink) {
	s.mu.Lock()
	if s.links[l.index] == l {
		delete(s.links, l.index)
		s.retired[l.index] = true
	}
	s.mu.Unlock()
}

// StreamLink is one Link's frames on a Stream.
type StreamLink struct {
	stream     *Stream
	index      uint32
	incoming   *packetbuf.Queue
	queued     atomic.Int64
	queueLimit atomic.Int64
	overrun    atomic.Bool
	first      *packetbuf.Buffer
	once       sync.Once
}

func (l *StreamLink) Index() uint32    { return l.index }
func (l *StreamLink) Shared() bool     { return l.stream.shared.Load() }
func (l *StreamLink) SharedLinks() int { return max(1, l.stream.Links()) }

// SetQueueLimit updates the queued-body byte bound for a shared StreamLink to
// match a dynamically granted credit window plus control slack.
func (l *StreamLink) SetQueueLimit(window int64) {
	limit := max(int64(sharedQueueBytes), window+sharedQueueSlack)
	for {
		cur := l.queueLimit.Load()
		if limit <= cur || l.queueLimit.CompareAndSwap(cur, limit) {
			return
		}
	}
}

// Stream is the connection the Link is on.
func (l *StreamLink) Stream() *Stream      { return l.stream }
func (l *StreamLink) LocalAddr() net.Addr  { return l.stream.LocalAddr() }
func (l *StreamLink) RemoteAddr() net.Addr { return l.stream.RemoteAddr() }

// Close ends the Link; a direct connection closes with its only Link.
func (l *StreamLink) Close() error {
	l.once.Do(func() {
		l.incoming.Close()
		if l.first != nil {
			l.first.Release()
			l.first = nil
		}
		l.stream.remove(l)
		if !l.stream.shared.Load() {
			l.stream.Close()
		}
	})
	return nil
}

// Send writes one whole frame.
func (l *StreamLink) Send(ctx context.Context, frame []byte) error {
	return l.stream.write(ctx, frame)
}

// SendFrames writes whole frames laid out back to back.
func (l *StreamLink) SendFrames(ctx context.Context, frames []byte) error {
	return l.stream.write(ctx, frames)
}

// SendParts writes whole frames given as parts.
func (l *StreamLink) SendParts(ctx context.Context, parts [][]byte) error {
	return l.stream.writeParts(ctx, parts)
}

func (l *StreamLink) Receive(ctx context.Context) ([]byte, error) {
	frames, err := l.ReceiveOwnedBatch(ctx)
	if err != nil {
		return nil, err
	}
	defer packetbuf.ReleaseAll(frames[1:])
	defer frames[0].Release()
	if len(frames) > 1 {
		return nil, errors.New("receive of one frame got several")
	}
	return append([]byte(nil), frames[0].Data...), nil
}

// ReceiveOwnedBatch returns whole frames, header included, whose buffers the
// caller owns.
func (l *StreamLink) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	if l.first != nil {
		first := l.first
		l.first = nil
		return []*packetbuf.Buffer{first}, nil
	}
	if l.stream.shared.Load() {
		out := make([]*packetbuf.Buffer, packetbuf.BatchSize)
		n, err := l.incoming.Read(ctx, out)
		for _, frame := range out[:n] {
			l.queued.Add(-int64(len(frame.Data) - wire.StreamHeaderSize))
		}
		if err != nil && l.overrun.Load() {
			err = ErrCreditOverrun
		}
		return out[:n], err
	}
	l.stream.readMu.Lock()
	defer l.stream.readMu.Unlock()
	frames, err := l.stream.readFrames(ctx, 32)
	if err != nil {
		return nil, err
	}
	for _, frame := range frames {
		if index := binary.BigEndian.Uint32(frame.Data); index != l.index {
			packetbuf.ReleaseAll(frames)
			l.stream.Close()
			return nil, errors.New("frame for another Link on a direct stream")
		}
	}
	return frames, nil
}

func (l *StreamLink) UseKernelWriteBacklog() error {
	if wrapper, ok := l.stream.conn.(WriteBacklog); ok {
		return wrapper.UseKernelWriteBacklog()
	}
	return UseKernelTCPBacklog(l.stream.conn)
}

// TCPInfo reports the TCP connection the Link's stream runs on. Links that
// share a connection report the same one.
func (l *StreamLink) TCPInfo() (TCPInfo, bool) {
	if wrapper, ok := l.stream.conn.(TCPInfoReporter); ok {
		return wrapper.TCPInfo()
	}
	return TCPInfoOf(l.stream.conn)
}

func (l *StreamLink) ReceiveWindow() (int, bool) {
	if wrapper, ok := l.stream.conn.(ReceiveWindowed); ok {
		return wrapper.ReceiveWindow()
	}
	return TCPReceiveWindow(l.stream.conn)
}

func deadline(ctx context.Context, set func(time.Time) error) (func(), error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	limit, _ := ctx.Deadline()
	if err := set(limit); err != nil {
		return nil, err
	}
	finished := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { set(time.Now()); close(finished) })
	return func() {
		if !stop() {
			<-finished
		}
		set(time.Time{})
	}, nil
}

func ctxError(ctx context.Context, err error) error {
	if err != nil {
		if cause := ctx.Err(); cause != nil {
			return cause
		}
		var timeout net.Error
		if limit, ok := ctx.Deadline(); ok && !time.Now().Before(limit) && errors.As(err, &timeout) && timeout.Timeout() {
			return context.DeadlineExceeded
		}
	}
	return err
}

func writeFull(w io.Writer, buf []byte) error {
	for len(buf) > 0 {
		n, err := w.Write(buf)
		if n < 0 || n > len(buf) {
			return io.ErrShortWrite
		}
		buf = buf[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

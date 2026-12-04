package link

import (
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	linkStateQueue = 256
	// Leave room for multiple kernel GSO bursts while writers process bounded
	// batches. The queue is still finite; control messages use a separate queue.
	queueSize = 512
	// TCP-backed links retain at most 256 KiB of queued plaintext frames.
	tcpQueueBytes = 256 * 1024
	// acceptedProbe paces an accepted Link's own RTT samples.
	acceptedProbe = 30 * time.Second
	// tcpRTOMin is Linux's minimum TCP retransmission timeout.
	tcpRTOMin = 200 * time.Millisecond
)

var ErrQueueFull = errors.New("link packet queue is full")

// ErrTCPOverTCP refuses TCP packets on a TCP, WS, WSS or gRPC Link: TCP
// crosses those Links only as streams.
var ErrTCPOverTCP = errors.New("TCP packets are not sent on a TCP-backed Link")
var ErrUnavailable = errors.New("edge has no healthy link")

type Channel interface {
	ID() string
	Send(context.Context, []byte) error
	// ReceiveOwnedBatch transfers ownership of every returned buffer.
	ReceiveOwnedBatch(context.Context) ([]*packetbuf.Buffer, error)
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	NeedsRekey() bool
	Created() time.Time
	// RenewalDue reports that the channel is older than after, or that its
	// keys need renewing sooner.
	RenewalDue(after time.Duration) bool
	// ReceiveWindow reports the kernel's receive buffer of the connection,
	// when it is a kernel TCP socket.
	ReceiveWindow() (int, bool)
}
type Info struct {
	NetworkID, EdgeID, PeerID model.ID
	CandidateID               string
	Transport                 model.Transport
}
type Options struct {
	// Heartbeat probes every Link at a fixed cadence: Link failure drives
	// route convergence, so idle Links fail as quickly as busy ones.
	Heartbeat, Timeout, WriteTimeout, RenewAfter time.Duration
	// Accepted Links leave liveness probing to the dialer: received pings
	// prove liveness, and own pings only sample RTT every acceptedProbe.
	// The ping format is unchanged, so older peers keep probing as before.
	Accepted bool
	// PathExchange is enabled by the authenticated introduction capability.
	PathExchange bool
	// Streams carries byte streams on this Link when both sides support them.
	// The accepting side sets StreamHello and announces support; the dialing
	// side enables streams when that announcement arrives.
	Streams     StreamHandler
	StreamHello bool
	// QUICStreams carries per-hop byte streams and packets on native QUIC
	// substreams instead of Stream 0 multiplexing when both sides support it.
	QUICStreams       bool
	QUICStreamHello   bool
	QUICStreamHandler QUICStreamHandler
	Substreams        *SubstreamProvider
	// Resume offers (dialer) or confirms (acceptor) resumable TCP sessions on
	// the streams. The acceptor confirms with a hello message.
	Resume bool
	// Windows offers (dialer) or confirms (acceptor) stream windows that
	// follow the kernel's receive buffer, whose acknowledgements state what
	// the receiver consumed. The acceptor confirms with a hello message.
	Windows bool
	// LinkState carries link-state advertisements; LinkStateHello is set by
	// the accepting side, as for streams. Any transport may carry them.
	LinkState      LinkStateHandler
	LinkStateHello bool
	// SizeProbe holds the Link back from traffic until a full-size probe is
	// answered; see sizeprobe.go. SizeProbeHello is set by the accepting side.
	SizeProbe      bool
	SizeProbeHello bool
	// Failed is called when the Link turns unhealthy or stops so routing can react
	// without waiting for its next poll. It must not block.
	Failed func()
}

// Headers rebuilds the packet header an IP message does not carry from the
// active forwarding table.
type Headers interface {
	// Rebuild writes the packet header into header[:wire.OverlayHeaderSize] for
	// payload, or reports that its addresses have no admitted owners.
	Rebuild(header []byte, network [16]byte, hopLimit uint8, payload []byte) bool
}

// LinkStateHandler receives advertisements; payload is only valid during the call.
type LinkStateHandler interface {
	LinkStateReady(*Link)
	ReceiveLinkState(*Link, []byte)
}

// StreamHandler owns stream state for every Link of one Edge. Frames returned by
// PullStream start with the stream message kind and must not be modified later;
// the Link releases each frame's owner, if any, once it sent the frame.
type StreamHandler interface {
	StreamsReady(*Link)
	// ReceiveStream may keep raw beyond the call only as an owner of its
	// buffer (nil when raw is not pooled).
	ReceiveStream(*Link, []byte, *packetbuf.Buffer) bool
	PullStream(*Link, [][]byte, []*packetbuf.Buffer) int
	// LinkHealthy reports that a Link carrying streams became healthy.
	LinkHealthy(*Link)
}

func (o Options) defaults() Options {
	if o.Heartbeat <= 0 {
		o.Heartbeat = 2 * time.Second
	}
	if o.Timeout <= 0 {
		o.Timeout = 6 * time.Second
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 2 * time.Second
	}
	if o.RenewAfter <= 0 {
		o.RenewAfter = 50 * time.Minute
	}
	return o
}

type Link struct {
	channel                       Channel
	info                          Info
	options                       Options
	headers                       Headers
	ctx                           context.Context
	cancel                        context.CancelFunc
	stopOnce                      sync.Once
	wg                            sync.WaitGroup
	done                          chan struct{}
	data                          [queueSize]queuedPacket
	dataHead, dataCount           int
	dataBytes                     int
	dataReady                     chan struct{}
	retime                        chan struct{} // SetTiming wakes the health loop
	selection                     chan Selection
	retirements                   chan Retirement
	pathEnabled, pathAcknowledged bool
	observedLocal                 string
	lastPath                      time.Time
	// Odd generations permit data; changing generations invalidates queued data.
	dataGeneration atomic.Uint64
	// loggedActive tracks selection for logs only. New Links start with an
	// active data generation, so it cannot be derived from dataGeneration.
	loggedActive atomic.Bool
	// loggedUp records that "link up" was logged: the Link became healthy.
	// up, set by its Edge, then runs once.
	loggedUp atomic.Bool
	up       atomic.Pointer[func()]
	// keep, set by its Edge, lets a selected Link keep probing and carrying
	// traffic after missed health checks until a replacement takes over.
	keep         atomic.Pointer[func() bool]
	held         bool
	control      chan []byte
	ownedPackets *packetbuf.Queue
	queueMu      sync.Mutex
	mu           sync.Mutex
	pending      map[uint64]time.Time
	nextPing     uint64
	lastPong     time.Time
	lastPing     time.Time
	probeSince   time.Time
	started      time.Time
	peerPing     time.Time
	// A ping carries the nonce of the last pong its sender received. When
	// that grows, the peer has received a newer message from this side:
	// confirmed is the largest such nonce, peerHeard when it last grew, and
	// lastPongNonce what this side's own pings confirm.
	confirmed uint64
	peerHeard time.Time
	// streamSeen is when stream bytes last arrived, in Unix nanoseconds; see
	// movedLocked.
	streamSeen      atomic.Int64
	lastPongNonce   uint64
	rtt             time.Duration
	sent, lost      uint64
	rx, tx, dropped atomic.Uint64
	streamsReady    atomic.Bool
	quicStreams     atomic.Bool
	packetSubSet    atomic.Bool
	packetSubReady  atomic.Bool
	packetSubWake   chan struct{}
	hopAckMu        sync.Mutex
	hopAcks         map[uint64]hopAckEntry
	hopAckOrder     []uint64
	hopAckWake      chan struct{}
	resume          atomic.Bool
	windows         atomic.Bool
	streamWake      chan struct{}
	linkStateReady  atomic.Bool
	linkStateOut    chan []byte
	linkStateLost   atomic.Uint64
	networkWire     [16]byte
	// tcpPackets counts TCP packets refused on a TCP-backed Link: TCP over
	// TCP, which access TCP termination exists to prevent.
	tcpPackets atomic.Uint64
	// Size probe state, guarded by mu. The zero value is a verified Link.
	sizeMode     sizeProbeMode
	unverified   bool
	sizeNonce    uint64
	sizeSent     time.Time
	sizeVerified time.Time
	sizeFailed   bool
}

func validTiming(heartbeat, timeout time.Duration) error {
	if heartbeat <= 0 || timeout < 2*heartbeat || timeout/heartbeat > 64 {
		return errors.New("link timeout must span 2–64 heartbeats")
	}
	return nil
}

func New(parent context.Context, channel Channel, info Info, headers Headers, options Options) (*Link, error) {
	options = options.defaults()
	if err := validTiming(options.Heartbeat, options.Timeout); err != nil {
		return nil, err
	}
	if channel == nil || headers == nil || channel.ID() == "" || info.CandidateID == "" || !info.Transport.Valid() {
		return nil, errors.New("invalid link identity")
	}
	for _, id := range []model.ID{info.NetworkID, info.EdgeID, info.PeerID} {
		if err := id.Validate(); err != nil {
			return nil, err
		}
	}
	ctx, cancel := context.WithCancel(parent)
	l := &Link{channel: channel, info: info, options: options, headers: headers, ctx: ctx, cancel: cancel, done: make(chan struct{}), dataReady: make(chan struct{}, 1), retime: make(chan struct{}, 1), selection: make(chan Selection, 8), control: make(chan []byte, 16), ownedPackets: packetbuf.NewQueue(queueSize), pending: map[uint64]time.Time{}, started: time.Now()}
	l.pathEnabled = options.PathExchange
	l.retirements = make(chan Retirement, 8)
	l.streamWake = make(chan struct{}, 1)
	l.packetSubWake = make(chan struct{}, 1)
	l.hopAckWake = make(chan struct{}, 1)
	l.linkStateOut = make(chan []byte, linkStateQueue)
	l.dataGeneration.Store(1)
	// The size-probe hello must precede every other message; see sizeprobe.go.
	l.initSizeProbe()
	if options.Windows && options.Accepted {
		// Before the streams' announcement: the dialer knows the windows'
		// format before it sends a stream frame.
		l.control <- []byte{wire.MsgWindowHello, 1}
		l.windows.Store(true)
	}
	if options.Resume && options.Accepted {
		// Before the streams' announcement: the dialer knows resumable
		// sessions are supported before StreamsReady exposes the Link.
		l.control <- []byte{wire.MsgResumeHello, 1}
		l.resume.Store(true)
	}
	if options.QUICStreams && options.QUICStreamHello && l.info.Transport == model.QUIC && options.Substreams != nil && options.QUICStreamHandler != nil {
		l.control <- []byte{wire.MsgQUICStreamHello, 1}
		l.quicStreams.Store(true)
		l.streamsReady.Store(true)
	} else if options.Streams != nil && options.StreamHello && l.tcpBacked() {
		// Prior capability hellos precede streamHello, which precedes every stream frame.
		l.control <- []byte{wire.MsgStreamHello, 1}
		l.streamsReady.Store(true)
	}
	if options.LinkState != nil && options.LinkStateHello {
		l.control <- []byte{wire.MsgLinkStateHello, 1}
		l.linkStateReady.Store(true)
	}
	if _, err := hex.Decode(l.networkWire[:], []byte(info.NetworkID)); err != nil {
		cancel()
		return nil, err
	}
	l.wg.Add(3)
	go l.readLoop()
	go l.writeLoop()
	go l.healthLoop()
	if l.quicStreams.Load() {
		l.startQUICSubstreams(false)
		options.QUICStreamHandler.QUICStreamsReady(l)
	} else if l.streamsReady.Load() {
		options.Streams.StreamsReady(l)
	}
	if l.linkStateReady.Load() {
		options.LinkState.LinkStateReady(l)
	}
	go func() {
		l.wg.Wait()
		l.ownedPackets.Close()
		close(l.done)
	}()
	return l, nil
}

type queuedPacket struct {
	generation uint64
	raw        []byte
	buffer     *packetbuf.Buffer
}

// Selection messages are delivered separately so overlay backpressure cannot
// block negotiation. The sender retries dropped control messages.
func (l *Link) Selections() <-chan Selection { return l.selection }
func (l *Link) setActive(active bool) {
	generation := l.dataGeneration.Load()
	if (generation%2 == 1) != active {
		l.dataGeneration.Add(1)
	}
	if l.loggedActive.Swap(active) != active {
		if active {
			slog.Info("link selected", l.logAttrs()...)
		} else {
			slog.Info("link deselected", l.logAttrs()...)
		}
	}
}

// logAttrs identifies the Link in health and selection logs.
func (l *Link) logAttrs(extra ...any) []any {
	attrs := []any{"peer", l.info.PeerID, "edge", l.info.EdgeID, "candidate", l.info.CandidateID, "transport", l.info.Transport}
	if l.channel != nil {
		if remote := l.channel.RemoteAddr(); remote != nil {
			attrs = append(attrs, "remote", remote.String())
		}
		attrs = append(attrs, "link", l.ID())
	}
	return append(attrs, extra...)
}
func (l *Link) ID() string         { return l.channel.ID() }
func (l *Link) StreamsReady() bool { return l.streamsReady.Load() }

// Resume reports whether both ends carry resumable TCP sessions.
func (l *Link) Resume() bool { return l.resume.Load() }

// Windows reports whether both sides take stream windows from the kernel's
// receive buffer.
func (l *Link) Windows() bool { return l.windows.Load() }

// ReceiveWindow reports the kernel's receive buffer of this Link's
// connection, when its transport is a kernel TCP socket.
func (l *Link) ReceiveWindow() (int, bool) {
	return l.channel.ReceiveWindow()
}

func (l *Link) LinkStateReady() bool { return l.linkStateReady.Load() }

// LinkStateLost counts advertisements dropped by a full send queue; the
// origin's periodic refresh repairs them.
func (l *Link) LinkStateLost() uint64 { return l.linkStateLost.Load() }

// SendLinkState queues one advertisement without blocking.
func (l *Link) SendLinkState(payload []byte) bool {
	if !l.linkStateReady.Load() || len(payload)+1 > wire.MaxOverlayFrame {
		return false
	}
	select {
	case l.linkStateOut <- append([]byte{wire.MsgLinkState}, payload...):
		return true
	default:
		l.linkStateLost.Add(1)
		return false
	}
}

// WakeStreams asks the writer to pull stream frames. It never blocks.
func (l *Link) WakeStreams() {
	select {
	case l.streamWake <- struct{}{}:
	default:
	}
}
func (l *Link) Info() Info            { return l.info }
func (l *Link) Done() <-chan struct{} { return l.done }
func (l *Link) Created() time.Time    { return l.channel.Created() }
func (l *Link) RenewalDue() bool {
	return l.channel.RenewalDue(l.options.RenewAfter)
}
func (l *Link) stop() {
	l.stopOnce.Do(func() { l.queueMu.Lock(); l.cancel(); l.queueMu.Unlock(); l.channel.Close() })
}
func (l *Link) Close() error {
	l.stop()
	<-l.done
	return nil
}
func (l *Link) ReadOwnedBatch(ctx context.Context, dst []*packetbuf.Buffer) (int, error) {
	return l.ownedPackets.Read(ctx, dst)
}
func (l *Link) Stats() model.LinkStatus {
	l.mu.Lock()
	defer l.mu.Unlock()
	healthy := l.healthyLocked(time.Now())
	loss := float64(0)
	if l.sent > 0 {
		loss = float64(l.lost) / float64(l.sent)
	}
	local := ""
	if address := l.channel.LocalAddr(); address != nil {
		local = address.String()
	}
	return model.LinkStatus{NetworkID: l.info.NetworkID, EdgeID: l.info.EdgeID, LinkID: l.ID(), CandidateID: l.info.CandidateID, Transport: l.info.Transport, Local: local, ObservedLocal: l.observedLocal, Remote: l.channel.RemoteAddr().String(), Healthy: healthy, Unhealthy: !healthy && l.unhealthyLocked(), RTTMillis: float64(l.rtt) / float64(time.Millisecond), Loss: loss, RXBytes: l.rx.Load(), TXBytes: l.tx.Load(), Dropped: l.dropped.Load(), TCPPackets: l.tcpPackets.Load()}
}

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

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	linkStateQueue = 256
	// Leave room for multiple kernel GSO bursts while writers process bounded
	// batches. The queue is still finite; control messages use a separate queue.
	queueSize = 4096
	// TCP-backed links retain at most 256 KiB of queued plaintext frames.
	tcpQueueBytes = 256 * 1024
	// acceptedProbe paces an accepted Link's own RTT samples.
	acceptedProbe = 30 * time.Second
	// tcpRTOMin is Linux's minimum TCP retransmission timeout.
	tcpRTOMin = 200 * time.Millisecond
)

var ErrQueueFull = errors.New("link packet queue is full")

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
	Track func(*Link) func()
	// Heartbeat probes every Link at a fixed cadence: Link failure drives
	// route convergence, so idle Links fail as quickly as busy ones.
	Heartbeat, Timeout, WriteTimeout, RenewAfter time.Duration
	// Accepted Links leave liveness probing to the dialer: received pings
	// prove liveness, and own pings only sample RTT every acceptedProbe.
	Accepted bool
	// Streams carries byte streams on a TCP-backed Link.
	Streams StreamHandler
	// LinkState carries link-state advertisements; any carrier may.
	LinkState LinkStateHandler
	// SizeProbe holds the Link back from traffic until a full-size probe is
	// answered; see sizeprobe.go.
	SizeProbe bool
	// HelloAck is the acceptor's HELLO_ACK, sent again for a repeated HELLO.
	HelloAck []byte
	// Failed is called when the Link turns unhealthy or stops so routing can react
	// without waiting for its next poll. It must not block.
	Failed func()
	// Record takes the Link's events. It must not block.
	Record func(model.AgentEvent)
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
	channel             Channel
	info                Info
	options             Options
	headers             Headers
	ctx                 context.Context
	cancel              context.CancelFunc
	stopOnce            sync.Once
	wg                  sync.WaitGroup
	done                chan struct{}
	data                [queueSize]queuedPacket
	dataHead, dataCount int
	dataBytes           int
	dataReady           chan struct{}
	writes              atomic.Uint64 // rounds the writer began
	retime              chan struct{} // SetTiming wakes the health loop
	selection           chan Selection
	retirements         chan Retirement
	pathAcknowledged    bool
	observedLocal       string
	lastPath            time.Time
	// Odd generations permit data; changing generations invalidates queued data.
	dataGeneration atomic.Uint64
	// loggedActive tracks selection for logs only. New Links start with an
	// active data generation, so it cannot be derived from dataGeneration.
	loggedActive atomic.Bool
	// loggedUp records that "link up" was logged: the Link became healthy.
	// up, set by its Edge, then runs once.
	loggedUp atomic.Bool
	up       atomic.Pointer[func()]
	// renew asks for a replacement before RenewAfter.
	renew atomic.Bool
	// tcp counts what the kernel reported of the Link's connection, which
	// the Link's counters keep once the connection is closed.
	tcp tcpCounts
	// keep, set by its Edge, lets a selected Link keep probing and carrying
	// traffic after missed health checks until a replacement takes over.
	keep           atomic.Pointer[func() bool]
	held           bool
	control        chan []byte
	ownedPackets   *packetbuf.Queue
	queueMu        sync.Mutex
	mu             sync.Mutex
	pending        map[uint64]time.Time
	selectedProbes map[uint64]bool
	probes         [2]model.ProbeCounters
	recent         []probeOutcome
	nextPing       uint64
	lastPong       time.Time
	lastPing       time.Time
	probeSince     time.Time
	started        time.Time
	peerPing       time.Time
	// A ping carries the nonce of the last pong its sender received. When
	// that grows, the peer has received a newer message from this side:
	// confirmed is the largest such nonce, peerHeard when it last grew, and
	// lastPongNonce what this side's own pings confirm.
	confirmed uint64
	peerHeard time.Time
	// trafficSeen is when validated payload traffic (IP, data, or stream) last
	// arrived, in Unix nanoseconds; see movedLocked.
	trafficSeen atomic.Int64
	// received is when anything last arrived from the peer, in Unix
	// nanoseconds: what a client compares across its edges.
	received        atomic.Int64
	lastPongNonce   uint64
	rtt             time.Duration
	sent, lost      uint64
	rx, tx, dropped atomic.Uint64
	streamsReady    atomic.Bool
	streamWake      chan struct{}
	linkStateReady  atomic.Bool
	linkStateOut    chan []byte
	linkStateLost   atomic.Uint64
	networkWire     [16]byte
	// Size probe state, guarded by mu. The zero value is a verified Link.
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
	l.retirements = make(chan Retirement, 8)
	l.streamWake = make(chan struct{}, 1)
	l.linkStateOut = make(chan []byte, linkStateQueue)
	l.dataGeneration.Store(1)
	l.initSizeProbe()
	if options.Streams != nil && l.tcpBacked() {
		l.streamsReady.Store(true)
	}
	l.linkStateReady.Store(options.LinkState != nil)
	if _, err := hex.Decode(l.networkWire[:], []byte(info.NetworkID)); err != nil {
		cancel()
		return nil, err
	}
	var finish func()
	if options.Track != nil {
		finish = options.Track(l)
	}
	l.wg.Add(3)
	go l.readLoop()
	go l.writeLoop()
	go l.healthLoop()
	if l.streamsReady.Load() {
		options.Streams.StreamsReady(l)
	}
	if l.linkStateReady.Load() {
		options.LinkState.LinkStateReady(l)
	}
	go func() {
		l.wg.Wait()
		// What the peer sent before it ended the Link is still delivered.
		l.ownedPackets.End()
		if finish != nil {
			finish()
		}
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
			l.record(model.EventLinkSelected, "")
		} else {
			slog.Info("link deselected", l.logAttrs()...)
			l.record(model.EventLinkDeselected, "")
		}
	}
}

// record reports one of the Link's events.
func (l *Link) record(kind, reason string) {
	if l.options.Record != nil {
		l.options.Record(model.AgentEvent{Kind: kind, NetworkID: l.info.NetworkID, EdgeID: l.info.EdgeID, LinkID: l.ID(), Transport: l.info.Transport, Reason: reason})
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
	case l.linkStateOut <- wire.AppendLinkState(nil, payload):
		return true
	default:
		l.linkStateLost.Add(1)
		return false
	}
}

// wait polls ready until it holds, the Link ended or the caller gave up.
func (l *Link) wait(ctx context.Context, ready func() bool) error {
	for !ready() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-l.ctx.Done():
			return net.ErrClosed
		case <-time.After(time.Millisecond):
		}
	}
	return nil
}

// Flush waits until the writer has written the packets queued before the call,
// and the stream frames it pulled before.
func (l *Link) Flush(ctx context.Context) error {
	if err := l.wait(ctx, func() bool {
		l.queueMu.Lock()
		defer l.queueMu.Unlock()
		return l.dataCount == 0
	}); err != nil {
		return err
	}
	// What the writer took last is written when it begins the next round.
	round := l.writes.Load()
	return l.wait(ctx, func() bool {
		l.WakeStreams()
		return l.writes.Load() > round
	})
}

// confirmEvery is how often Confirm asks again: a UDP Link may lose the
// question or its answer.
const confirmEvery = 200 * time.Millisecond

// Confirm waits until the peer has received what Flush wrote. Written is not
// received: closing a TCP connection that holds unread bytes makes the kernel
// reset it and discard what it has not sent. A Link that is not healthy cannot
// confirm anything.
func (l *Link) Confirm(ctx context.Context) error {
	if !l.Healthy() {
		return nil
	}
	var first uint64
	var asked time.Time
	return l.wait(ctx, func() bool {
		l.mu.Lock()
		defer l.mu.Unlock()
		if first != 0 && l.lastPongNonce >= first {
			return true
		}
		if now := time.Now(); now.Sub(asked) >= confirmEvery && l.pingLocked(now) {
			asked = now
			if first == 0 {
				first = l.nextPing
			}
		}
		return false
	})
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
	return l.renew.Load() || l.channel.RenewalDue(l.options.RenewAfter)
}

// Renew has the Link replaced as at its renewal time; KeepRenewing(false)
// withdraws that.
func (l *Link) Renew()                 { l.renew.Store(true) }
func (l *Link) KeepRenewing(keep bool) { l.renew.Store(keep) }
func (l *Link) stop() {
	l.stopOnce.Do(func() {
		l.TCPInfo() // the connection's last counts, for the Link's settled counters
		l.queueMu.Lock()
		l.cancel()
		l.queueMu.Unlock()
		l.channel.Close()
	})
}

// Close ends the Link and drops the packets nobody has read from it.
func (l *Link) Close() error {
	l.stop()
	<-l.done
	l.ownedPackets.Close()
	return nil
}

// Retire closes a Link another one replaced; on a shared connection CLOSE
// tells the peer it was retired.
func (l *Link) Retire() error {
	if c, ok := l.channel.(*NoiseChannel); ok {
		c.closeFor(wire.CloseRetired)
	}
	return l.Close()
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
	status := model.LinkStatus{NetworkID: l.info.NetworkID, EdgeID: l.info.EdgeID, LinkID: l.ID(), CandidateID: l.info.CandidateID, Transport: l.info.Transport, Local: local, ObservedLocal: l.observedLocal, Remote: l.channel.RemoteAddr().String(), Healthy: healthy, Unhealthy: !healthy && l.unhealthyLocked(), RTTMillis: float64(l.rtt) / float64(time.Millisecond), Loss: loss, RXBytes: l.rx.Load(), TXBytes: l.tx.Load(), Dropped: l.dropped.Load(), MTUErrors: l.mtuErrors()}
	status.State, status.Reason = l.stateLocked(healthy)
	if at := l.received.Load(); at != 0 {
		status.Received = time.Unix(0, at)
	}
	status.Accepted = l.options.Accepted
	status.ProbeWindow = true
	l.pruneOutcomes(time.Now())
	for _, o := range l.recent {
		if o.timeout {
			status.RecentTimeout++
		} else {
			status.RecentSuccess++
		}
	}
	return status
}

// stateLocked is where the Link stands by itself; its Edge refines it.
func (l *Link) stateLocked(healthy bool) (model.LinkState, model.LinkReason) {
	switch {
	case l.held && l.sizeFailed:
		return model.LinkHeld, model.LinkReason{Code: model.ReasonSizeProbeFailed}
	case l.held:
		return model.LinkHeld, model.LinkReason{Code: model.ReasonTimeout}
	case healthy:
		return model.LinkHealthy, model.LinkReason{}
	case l.sizeFailed:
		return model.LinkFailed, model.LinkReason{Code: model.ReasonSizeProbeFailed}
	case l.unverified:
		return model.LinkProbing, model.LinkReason{Code: model.ReasonSizeProbePending}
	case !l.loggedUp.Load() && l.ctx.Err() == nil:
		// The first heartbeat has not been answered yet.
		return model.LinkProbing, model.LinkReason{}
	}
	return model.LinkFailed, model.LinkReason{Code: model.ReasonTimeout}
}

// TCPInfo is the kernel's view of the Link's TCP connection: nil for a Link
// that does not run on one. Its counts are those since the connection began;
// once the connection is closed they are the last ones read.
func (l *Link) TCPInfo() *model.TCPInfo {
	r, ok := l.channel.(carrier.TCPInfoReporter)
	if !ok {
		return nil
	}
	info, ok := r.TCPInfo()
	return l.tcp.read(info, ok)
}

// tcpCounts sums the kernel's counts of a connection. The kernel keeps them
// in 16 or 32 bits, which wrap: each read adds what each count grew since
// the one before, in its own width.
type tcpCounts struct {
	mu    sync.Mutex
	last  carrier.TCPInfo
	total *model.TCPInfo
}

// read adds info, when ok, and returns a copy of the sums; nil before any.
func (c *tcpCounts) read(info carrier.TCPInfo, ok bool) *model.TCPInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ok {
		c.total = addTCPInfo(c.total, c.last, info)
		c.last = info
	}
	if c.total == nil {
		return nil
	}
	v := *c.total
	return &v
}

// addTCPInfo adds to total what each of info's counts grew since last, the
// zero value before the first read. A difference in a count's own width is
// what it grew, past a wrap too.
func addTCPInfo(total *model.TCPInfo, last, info carrier.TCPInfo) *model.TCPInfo {
	var v model.TCPInfo
	if total != nil {
		v = *total
	}
	c := &v.TCPCounters
	c.RetransSegs += uint64(info.RetransSegs - last.RetransSegs)
	c.RetransBytes += info.RetransBytes - last.RetransBytes
	c.DSACKDups += uint64(info.DSACKDups - last.DSACKDups)
	c.RTOs += uint64(info.RTOs - last.RTOs)
	c.RTORecoveries += uint64(info.RTORecoveries - last.RTORecoveries)
	c.RTOTimeMs += uint64(info.RTOTimeMs - last.RTOTimeMs)
	c.DataSegsOut += uint64(info.DataSegsOut - last.DataSegsOut)
	c.BytesSent += info.BytesSent - last.BytesSent
	v.SndCwnd = info.SndCwnd
	c.Fields = modelTCPFields(info.Fields)
	return &v
}

// modelTCPFields are the model's names of the fields the kernel filled.
func modelTCPFields(fields carrier.TCPField) model.TCPField {
	var out model.TCPField
	for carrierField, field := range map[carrier.TCPField]model.TCPField{
		carrier.TCPSndCwnd: model.TCPSndCwnd, carrier.TCPRetransSegs: model.TCPRetransSegs, carrier.TCPRetransBytes: model.TCPRetransBytes,
		carrier.TCPDSACKDups: model.TCPDSACKDups, carrier.TCPRTOs: model.TCPRTOs, carrier.TCPRTORecoveries: model.TCPRTORecoveries,
		carrier.TCPRTOTime: model.TCPRTOTime, carrier.TCPDataSegsOut: model.TCPDataSegsOut, carrier.TCPBytesSent: model.TCPBytesSent,
	} {
		if fields&carrierField != 0 {
			out |= field
		}
	}
	return out
}

// mtuErrors are the carrier's counts of messages too large for the path.
func (l *Link) mtuErrors() model.MTUErrors {
	r, ok := l.channel.(carrier.MTUReporter)
	if !ok {
		return model.MTUErrors{}
	}
	m := r.MTUErrors()
	return model.MTUErrors{MessageSize: m.MessageSize, Last: m.Last}
}

// Counters returns a consistent probe snapshot independently of selector state.
func (l *Link) Counters() model.LinkCounters {
	tcp := l.TCPInfo()
	l.mu.Lock()
	defer l.mu.Unlock()
	c := model.LinkCounters{
		CounterKey: model.CounterKey{NetworkID: l.info.NetworkID, EdgeID: l.info.EdgeID, Transport: l.info.Transport, Accepted: l.options.Accepted},
		RX:         l.rx.Load(), TX: l.tx.Load(), Dropped: l.dropped.Load(), MTUErrors: l.mtuErrors().Total(), Probes: l.probes,
	}
	if tcp != nil {
		c.TCP, c.TCPCounters = true, tcp.TCPCounters
	}
	return c
}

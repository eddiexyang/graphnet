package streamproxy

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// A resumable connection is a session between its ingress, which terminates
// the client's TCP, and its egress, which connects to the server: the only two
// Agents holding its tuple. Its bytes travel on a chain of streams along the
// current routes; relays copy them and keep no session state. Each end keeps
// what it sent until the other end delivered it (E, carried in the stream
// acknowledgements). When a route changes or a hop fails, the chain is reset
// and the ingress opens one of the next generation along the current routes,
// resending from E; the egress takes the newest generation and discards what
// it already has.
//
// An end keeps what it sent until the far end delivered it, at most a TCP
// send buffer (Keep). Nothing else along the chain keeps bytes, and one
// connection never waits on another's.
const (
	// defaultSendBuffer is an end's send buffer where the kernel's largest is
	// unknown.
	defaultSendBuffer = 64 << 20
	rebuildMin        = 200 * time.Millisecond
	rebuildMax        = 2 * time.Second
)

// An end without a working chain this long resets the connection.
var orphanLifetime = 30 * time.Second

// Response statuses for a chain's request.
const (
	StatusOK = 0
	// StatusRefused: the target or next hop is unavailable.
	StatusRefused = 1
	// StatusLegacy: a hop toward the destination does not support sessions.
	StatusLegacy = 2
	// StatusUnknown: the egress has no such session.
	StatusUnknown = 3
	// StatusOKAt answers a request with At: 8 bytes follow, the offset of the
	// first upstream byte the egress needs, which is what it has read.
	StatusOKAt = 4
	// StatusNoRoute: a hop has no route or no Link toward the destination
	// for now, as while routes converge. An older hop answers StatusRefused.
	StatusNoRoute = 5
	// StatusEnded: the egress ended the session after each end delivered the
	// other's end, so the asking end lacks only that news.
	StatusEnded = 7
	// StatusHopLimit: a hop exhausted the SYN's hop limit and sent ICMP Time
	// Exceeded to the source; the SYN is dropped, as a router drops it.
	StatusHopLimit = 8
)

var ErrLegacy = errors.New("a hop does not support resumable TCP")
var ErrUnknownSession = errors.New("egress has no such TCP session")
var ErrStaleGen = errors.New("TCP session generation superseded")
var ErrSessionEnded = errors.New("egress ended the TCP session")

// ErrHopLimit is a connection whose SYN ran out of hops on the way; the hop
// answered the source with ICMP Time Exceeded.
var ErrHopLimit = errors.New("TCP connection exceeded its hop limit")

// ErrNoRoute is a connection that has no path for now. As for a packet with
// no route, its SYN is dropped rather than answered, so the client retries.
var ErrNoRoute = errors.New("TCP connection has no route for now")
var errNoPath = errors.New("TCP session has no path")

type SessionID [16]byte

func NewSessionID() SessionID {
	var id SessionID
	rand.Read(id[:])
	return id
}

func (id SessionID) MarshalText() ([]byte, error) {
	return []byte(base64.RawURLEncoding.EncodeToString(id[:])), nil
}

func (id *SessionID) UnmarshalText(text []byte) error {
	raw, err := base64.RawURLEncoding.DecodeString(string(text))
	if err != nil || len(raw) != len(id) {
		return errors.New("invalid TCP session ID")
	}
	copy(id[:], raw)
	return nil
}

// ResponseError maps a chain response status to an error.
func ResponseError(status byte) error {
	switch status {
	case StatusOK, StatusOKAt:
		return nil
	case StatusLegacy:
		return ErrLegacy
	case StatusUnknown:
		return ErrUnknownSession
	case StatusNoRoute:
		return ErrNoRoute
	case StatusEnded:
		return ErrSessionEnded
	case StatusHopLimit:
		return ErrHopLimit
	default:
		return errors.New("TCP stream target refused")
	}
}

// Hop is a stream carrying a session's chain.
type Hop interface {
	Conn
	io.ReaderFrom
	// Begin starts session accounting: send is the session offset of the next
	// byte written.
	Begin(send uint64)
	// DeliverLocal reports what this hop's reader consumed as delivered;
	// SetDelivered reports a relay's far end instead.
	DeliverLocal()
	SetDelivered(e uint64)
	// PeerDelivered is how far the far end delivered what this hop sends.
	PeerDelivered() uint64
	OnDelivered(notify func())
	// PeerEnded reports that the far end delivered all this hop sent, its end
	// included. Done is closed once the hop failed or finished.
	PeerEnded() bool
	Done() <-chan struct{}
	// SetRetention keeps every byte sent from now on in k. Leftover returns
	// what a ReadFrom read but did not send.
	SetRetention(k *Keep)
	Leftover() []byte
	// Ended reports, after io.EOF, that the direction ended; Aborted that the
	// peer reset the connection.
	Ended() bool
	Aborted() bool
	Abort()
	AbortSession()
}

// Keep holds the bytes an end sent from the other end's delivered offset. It
// owns each chunk's buffer, if any, until it drops the chunk; at is where the
// chunk starts in its buffer's Data.
//
// It is the connection's send buffer: once the end acknowledged bytes to its
// socket, delivering them is the network's, and this end alone holds them
// until the far end delivered them. As a TCP send buffer, it holds at most
// the kernel's largest; the end reads its socket no further while it is full.
type Keep struct {
	mu     sync.Mutex
	chunks [][]byte
	owners []*packetbuf.Buffer
	at     []int
	base   uint64
	end    uint64
	closed bool
	limit  uint64
	wake   chan struct{} // closed when bytes are released
	budget *retained     // the Agent's total, or nil
}

func NewKeep() *Keep { return &Keep{limit: SendBuffer(), wake: make(chan struct{})} }

// Wait returns the room left in the end's send buffer once it is at least
// need bytes.
func (k *Keep) Wait(ctx context.Context, need int) (int, error) {
	for {
		k.mu.Lock()
		if k.closed {
			k.mu.Unlock()
			return math.MaxInt, nil
		}
		held := k.end - k.base
		wake := k.wake
		k.mu.Unlock()
		var shared <-chan struct{}
		if held+uint64(need) <= k.limit {
			room, changed := k.budget.room(held, need)
			if changed == nil {
				return int(min(room, k.limit-held, math.MaxInt)), nil
			}
			shared = changed
		}
		select {
		case <-wake:
		case <-shared:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// wakeLocked lets writers waiting for room check again.
func (k *Keep) wakeLocked() {
	close(k.wake)
	k.wake = make(chan struct{})
}

// Add appends data, which must not change afterwards, and becomes an owner of
// its buffer (nil when data is not pooled), where data starts at owner.Data[at].
func (k *Keep) Add(data []byte, owner *packetbuf.Buffer, at int) {
	if len(data) == 0 {
		return
	}
	k.mu.Lock()
	if !k.closed {
		owner.Retain()
		k.chunks = append(k.chunks, data)
		k.owners = append(k.owners, owner)
		k.at = append(k.at, at)
		k.end += uint64(len(data))
		k.budget.add(len(data))
	}
	k.mu.Unlock()
}

// retained totals the bytes an Agent's ends keep and bounds them together by
// one send buffer, as the kernel bounds what all its TCP sockets hold: while
// the total is below the limit an end keeps what its own buffer allows, and
// above it only an end that holds less than its equal share keeps more. Ends
// whose receivers stopped thus cannot grow, and no end waits on them for more
// than its share.
type retained struct {
	bytes atomic.Uint64
	mu    sync.Mutex
	ends  int
	limit uint64        // zero until first used: SendBuffer
	wake  chan struct{} // closed when bytes are released or an end leaves
}

func (r *retained) add(n int) {
	if r != nil {
		r.bytes.Add(uint64(n))
	}
}

func (r *retained) release(n uint64) {
	if r != nil && n > 0 {
		r.bytes.Add(-n)
		r.mu.Lock()
		r.wakeLocked()
		r.mu.Unlock()
	}
}

func (r *retained) total() uint64 { return r.bytes.Load() }

func (r *retained) wakeLocked() {
	if r.wake != nil {
		close(r.wake)
		r.wake = nil
	}
}

// join and leave count the ends that share the bound.
func (r *retained) join() {
	if r != nil {
		r.mu.Lock()
		r.ends++
		r.mu.Unlock()
	}
}

func (r *retained) leave() {
	if r != nil {
		r.mu.Lock()
		r.ends--
		r.wakeLocked()
		r.mu.Unlock()
	}
}

// room reports how many more bytes an end that keeps held may keep, when that
// is at least need, and otherwise a channel closed when it may have changed.
func (r *retained) room(held uint64, need int) (uint64, <-chan struct{}) {
	if r == nil {
		return math.MaxUint64, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.limit == 0 {
		r.limit = SendBuffer()
	}
	room := uint64(0)
	if total := r.bytes.Load(); total < r.limit {
		room = r.limit - total
	}
	if share := r.limit / uint64(max(r.ends, 1)); share > held {
		room = max(room, share-held)
	}
	if held == 0 {
		// An end that holds nothing always keeps its first bytes.
		room = max(room, uint64(need))
	}
	if room >= uint64(need) {
		return room, nil
	}
	if r.wake == nil {
		r.wake = make(chan struct{})
	}
	return 0, r.wake
}

// Release drops what the other end delivered.
func (k *Keep) Release(delivered uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	limit := min(delivered, k.end)
	if limit <= k.base {
		return
	}
	released := limit - k.base
	for len(k.chunks) > 0 && k.base+uint64(len(k.chunks[0])) <= limit {
		k.base += uint64(len(k.chunks[0]))
		k.owners[0].Release()
		k.chunks[0], k.owners[0] = nil, nil
		k.chunks, k.owners, k.at = k.chunks[1:], k.owners[1:], k.at[1:]
	}
	if len(k.chunks) > 0 && limit > k.base {
		k.chunks[0] = k.chunks[0][limit-k.base:]
		k.at[0] += int(limit - k.base)
		k.base = limit
	}
	k.budget.release(released)
	k.wakeLocked()
}

// Kept is a chunk of kept bytes, which start at Owner.Data[At], or Owner is
// nil.
type Kept struct {
	Data  []byte
	Owner *packetbuf.Buffer
	At    int
}

// From returns the kept bytes from offset on, without copying, and owns
// their buffers for the caller, which releases them once it is done.
func (k *Keep) From(offset uint64) ([]Kept, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if offset < k.base || offset > k.end {
		return nil, false
	}
	var out []Kept
	position := k.base
	for i, chunk := range k.chunks {
		if offset < position+uint64(len(chunk)) {
			skip := max(offset, position) - position
			k.owners[i].Retain()
			out = append(out, Kept{chunk[skip:], k.owners[i], k.at[i] + int(skip)})
		}
		position += uint64(len(chunk))
	}
	return out, true
}

func (k *Keep) bounds() (base, end uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.base, k.end
}

func (k *Keep) close() {
	k.mu.Lock()
	if !k.closed {
		k.closed = true
		k.budget.release(k.end - k.base)
		packetbuf.ReleaseAll(k.owners)
		k.chunks, k.owners, k.at = nil, nil, nil
		k.base = k.end
		k.wakeLocked()
		k.budget.leave()
	}
	k.mu.Unlock()
}

// Counters totals session events for an Agent's report.
type Counters struct {
	HopFailures    atomic.Uint64 // chains an end saw fail or reset
	Rebuilds       atomic.Uint64 // chains the ingress opened after one failed
	ReplayRequests atomic.Uint64 // replay requests the egress sent
	retained       retained      // bytes the ends keep
}

// Retained reports the bytes the Agent's ends keep now.
func (c *Counters) Retained() uint64 { return c.retained.total() }

// SetRetainedLimit bounds the total bytes retained across all session ends.
func (c *Counters) SetRetainedLimit(limit uint64) {
	if c == nil || limit == 0 {
		return
	}
	c.retained.mu.Lock()
	c.retained.limit = limit
	c.retained.mu.Unlock()
}

// OpenChain opens a chain of generation gen whose downstream bytes start at
// down and upstream bytes at up.
// It returns the offset from which the chain carries the downstream bytes:
// what the egress has read when it told, or down.
type OpenChain func(ctx context.Context, gen uint32, down, up uint64) (Hop, uint64, error)

type openingHopKey struct{}

// TrackOpeningHop makes a rebuilding end able to reset its new hop while
// the chain handshake is waiting for the egress's answer.
func TrackOpeningHop(ctx context.Context, hop Hop) bool {
	track, ok := ctx.Value(openingHopKey{}).(func(Hop) bool)
	return !ok || track(hop)
}

// WatchOpeningUpstream forwards a hop failure during a relay's downstream
// handshake, before RelayHops can take over.
func WatchOpeningUpstream(up, down Hop) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-up.Done():
		case <-stop:
			select {
			case <-up.Done():
			default:
				return
			}
		}
		if up.Aborted() {
			down.AbortSession()
		} else {
			down.Abort()
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}

// End is a session's ingress or egress: the connection Relay copies with the
// local one. Its writes go to the current chain and are kept until delivered;
// its reads come from the current chain, without what was already delivered.
type End struct {
	ctx       context.Context
	cancel    context.CancelFunc
	open      OpenChain        // ingress
	askReplay func(gen uint32) // egress
	counters  *Counters
	keep      *Keep

	mu   sync.Mutex
	cond *sync.Cond
	// hop is the write-side chain, published once any kept bytes were resent;
	// inHop is the read-side chain, published as soon as the chain handshake
	// completes so incoming reads never wait behind outgoing resend backpressure.
	hop   Hop
	inHop Hop
	// replacement is a hop being opened or replayed before write installation.
	replacement Hop
	gen         uint32
	nextGen     uint32
	in          uint64 // session offset where the hop's received bytes start
	inRead      uint64 // received bytes read from the hop
	read        uint64 // received bytes delivered to the local connection
	eof         bool   // the local connection ended its writes
	ended       bool   // the received direction ended
	leftover    []byte
	busy        bool
	// attempt cancels the chain being opened, so a route change does not
	// wait for an attempt along the old route; rerouted asks the next
	// attempt to start at once.
	attempt     context.CancelFunc
	rerouted    bool
	orphan      time.Time
	orphanTimer *time.Timer
	readDL      time.Time
	writeDL     time.Time
	readDLTmr   *time.Timer
	writeDLTmr  *time.Timer
	onDone      []func()
	done        bool
	closed      bool
	err         error

	// debug identifies the end in debug logs, as the session ID and role.
	debug []any
}

// SetDebugAttrs names this end in its debug logs.
func (e *End) SetDebugAttrs(attrs ...any) {
	e.mu.Lock()
	e.debug = attrs
	e.mu.Unlock()
}

func debugEnabled() bool { return slog.Default().Enabled(context.Background(), slog.LevelDebug) }

// debugLocked logs a decision about the session at debug level.
func (e *End) debugLocked(msg string, attrs ...any) {
	if debugEnabled() {
		slog.Debug(msg, append(append([]any{}, e.debug...), attrs...)...)
	}
}

// DebugState describes the end for a test failure report.
func (e *End) DebugState() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return fmt.Sprintf("%v gen=%d done=%t err=%v eof=%t ended=%t read=%d hop=%t inHop=%t replacement=%t busy=%t closed=%t orphan=%s",
		e.debug, e.gen, e.done, e.err, e.eof, e.ended, e.read, e.hop != nil, e.inHop != nil, e.replacement != nil, e.busy, e.closed, e.orphan.Format(time.RFC3339Nano))
}

func newEnd(parent context.Context, counters *Counters) *End {
	ctx, cancel := context.WithCancel(parent)
	e := &End{ctx: ctx, cancel: cancel, keep: NewKeep(), counters: counters}
	if counters != nil {
		counters.retained.mu.Lock()
		lim := counters.retained.limit
		counters.retained.mu.Unlock()
		if lim > 0 && lim < e.keep.limit {
			e.keep.limit = lim
		}
		e.keep.budget = &counters.retained
		e.keep.budget.join()
	}
	e.cond = sync.NewCond(&e.mu)
	return e
}

// StartIngress opens the first chain before the access connection is
// accepted, as a connected stream would be.
func StartIngress(ctx context.Context, open OpenChain, counters *Counters) (*End, error) {
	hop, _, err := open(ctx, 0, 0, 0)
	if err != nil {
		return nil, err
	}
	e := newEnd(context.Background(), counters)
	e.open = open
	e.mu.Lock()
	e.useLocked(hop, 0, 0)
	e.mu.Unlock()
	return e, nil
}

// NewEgress serves a session's first chain, answered already.
func NewEgress(parent context.Context, hop Hop, askReplay func(gen uint32), counters *Counters) *End {
	e := newEnd(parent, counters)
	e.askReplay = askReplay
	e.mu.Lock()
	e.useLocked(hop, 0, 0)
	e.mu.Unlock()
	return e
}

// useReadLocked installs hop as the session's read-side chain starting at in
// and begins outgoing accounting at out before any kept bytes are resent.
func (e *End) useReadLocked(hop Hop, out, in uint64) {
	// An end, not a relay, from its first acknowledgement on.
	hop.DeliverLocal()
	hop.Begin(out)
	hop.OnDelivered(func() {
		e.keep.Release(hop.PeerDelivered())
		e.mu.Lock()
		e.cond.Broadcast()
		e.mu.Unlock()
	})
	e.inHop, e.in, e.inRead = hop, in, 0
	e.orphan = time.Time{}
	if e.orphanTimer != nil {
		e.orphanTimer.Stop()
		e.orphanTimer = nil
	}
	if !e.readDL.IsZero() {
		if dl, ok := hop.(interface{ SetReadDeadline(time.Time) error }); ok {
			_ = dl.SetReadDeadline(e.readDL)
		}
	}
	e.cond.Broadcast()
}

// useWriteLocked publishes hop as the session's write-side chain after any
// kept bytes were resent.
func (e *End) useWriteLocked(hop Hop) {
	hop.SetRetention(e.keep)
	// What the chain delivered before it was in use, as of the bytes sent
	// again on it, frees room for a writer waiting on a full send buffer.
	e.keep.Release(hop.PeerDelivered())
	e.hop = hop
	if !e.writeDL.IsZero() {
		if dl, ok := hop.(interface{ SetWriteDeadline(time.Time) error }); ok {
			_ = dl.SetWriteDeadline(e.writeDL)
		}
	}
	e.cond.Broadcast()
}

// useLocked makes hop the session's initial chain; its received bytes start at in.
func (e *End) useLocked(hop Hop, out, in uint64) {
	e.useReadLocked(hop, out, in)
	e.useWriteLocked(hop)
}

// resend writes the kept bytes hop lacks starting at out. It runs without the
// lock: the writes wait for the hop's acknowledgements.
func (e *End) resend(hop Hop, out uint64) error {
	chunks, ok := e.keep.From(out)
	if !ok {
		return ErrUnknownSession
	}
	defer func() {
		for _, chunk := range chunks {
			chunk.Owner.Release()
		}
	}()
	// A hop that can sends the kept buffers themselves instead of copies.
	kept, _ := hop.(interface{ WriteKept(Kept) (bool, error) })
	for _, chunk := range chunks {
		if kept != nil {
			sent, err := kept.WriteKept(chunk)
			if err != nil {
				return err
			}
			if sent {
				continue
			}
		}
		if _, err := hop.Write(chunk.Data); err != nil {
			return err
		}
	}
	return nil
}

// Accept takes an egress's newer chain: it carries the upstream bytes from
// up, which this end kept, and its downstream bytes start at down, or with at
// at what this end has read. answer sends the chain's response with that
// offset before any byte is resent.
func (e *End) Accept(hop Hop, gen uint32, down, up uint64, at bool, answer func(from uint64) error) error {
	e.mu.Lock()
	if e.done {
		e.mu.Unlock()
		return ErrUnknownSession
	}
	if gen <= e.gen {
		e.mu.Unlock()
		return ErrStaleGen
	}
	if base, end := e.keep.bounds(); up < base || up > end {
		e.mu.Unlock()
		return ErrStaleGen
	}
	if old := e.hop; old != nil {
		old.Abort()
	}
	if old := e.inHop; old != nil && old != e.hop {
		old.Abort()
	}
	if old := e.replacement; old != nil && old != e.inHop && old != e.hop {
		old.Abort()
	}
	e.hop, e.inHop, e.gen = nil, nil, gen
	e.replacement = hop
	e.markOrphanLocked()
	if at {
		down = max(down, e.read)
	}
	e.mu.Unlock()
	err := answer(down)
	if err == nil {
		e.mu.Lock()
		if e.done {
			e.mu.Unlock()
			return ErrUnknownSession
		}
		if e.gen != gen {
			e.mu.Unlock()
			return ErrStaleGen
		}
		if hop.Aborted() {
			e.finishLocked(errAborted)
			e.mu.Unlock()
			return errAborted
		}
		e.useReadLocked(hop, up, down)
		e.mu.Unlock()
		err = e.resend(hop, up)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done {
		return ErrUnknownSession
	}
	if e.gen != gen {
		return ErrStaleGen
	}
	if hop.Aborted() {
		e.finishLocked(errAborted)
		return errAborted
	}
	e.replacement = nil
	if err != nil {
		if e.inHop == hop {
			e.inHop = nil
		}
		e.markOrphanLocked()
		e.cond.Broadcast()
		if !e.busy {
			e.busy = true
			go e.waitReplay(e.gen)
		}
		return err
	}
	e.useWriteLocked(hop)
	if e.eof {
		hop.CloseWrite()
	}
	return nil
}

// Reroute moves the session to a chain along the current routes. The
// current chain keeps carrying bytes until the new one is open.
func (e *End) Reroute() {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done || e.open == nil {
		return
	}
	if e.busy {
		if e.attempt != nil {
			e.rerouted = true
			e.attempt()
		}
		return
	}
	if e.hop == nil {
		return
	}
	e.busy = true
	go e.rebuild()
}

func (e *End) markOrphanLocked() {
	if !e.orphan.IsZero() {
		return
	}
	e.orphan = time.Now()
	var fire func()
	fire = func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.done || e.orphan.IsZero() {
			return
		}
		if rem := orphanLifetime - time.Since(e.orphan); rem > 0 {
			e.orphanTimer = time.AfterFunc(rem, fire)
			return
		}
		e.finishLocked(errNoPath)
	}
	e.orphanTimer = time.AfterFunc(orphanLifetime, fire)
}

// RequestReplay handles the egress's report that generation gen failed.
func (e *End) RequestReplay(gen uint32) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if gen == e.gen {
		if e.hop != nil {
			e.failLocked(e.hop)
		} else if e.inHop != nil {
			e.failLocked(e.inHop)
		}
	}
}

// Done is closed when the session ended.
func (e *End) Done() <-chan struct{} { return e.ctx.Done() }

// Clean reports, once the session is done, that it ended with each end
// delivering the other's end.
func (e *End) Clean() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.done && e.err == nil
}

// Gen returns the current generation.
func (e *End) Gen() uint32 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.gen
}

// failLocked drops a failed chain: the ingress builds the next one, the
// egress asks the ingress for it.
func (e *End) failLocked(hop Hop) {
	if e.done || (hop != e.hop && hop != e.inHop) {
		return
	}
	// The write side may discover a session reset after the local read
	// direction reached EOF. Release retained bytes instead of replaying.
	if hop.Aborted() {
		e.finishLocked(errAborted)
		return
	}
	e.counters.HopFailures.Add(1)
	hop.Abort()
	if e.hop == hop {
		e.hop = nil
	}
	if e.inHop == hop {
		e.inHop = nil
	}
	if e.hop == nil && e.inHop == nil {
		e.markOrphanLocked()
	}
	e.cond.Broadcast()
	if e.busy || e.replacement == hop {
		return
	}
	e.busy = true
	if e.open != nil {
		go e.rebuild()
	} else {
		go e.waitReplay(e.gen)
	}
}

func (e *End) rebuild() {
	delay := rebuildMin
	for {
		e.mu.Lock()
		if e.done {
			e.busy = false
			e.mu.Unlock()
			return
		}
		e.nextGen = max(e.nextGen, e.gen) + 1
		gen := e.nextGen
		down, _ := e.keep.bounds()
		up := e.read
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(e.ctx, ConnectTimeout)
		e.mu.Lock()
		e.attempt = cancel
		e.mu.Unlock()
		hop, from, err := e.open(context.WithValue(ctx, openingHopKey{}, e.trackOpeningHop), gen, down, up)
		e.mu.Lock()
		e.attempt = nil
		rerouted := e.rerouted
		e.rerouted = false
		if e.done {
			e.busy = false
			e.replacement = nil
			reset := e.err != nil
			e.mu.Unlock()
			cancel()
			if hop != nil {
				if reset {
					hop.AbortSession()
				} else {
					hop.Abort()
				}
			}
			return
		}
		if err == nil {
			// The old chain, if a reroute left it running, stops here: what it
			// carried past from is sent again on the new one.
			e.replacement = hop
			oldWrite := e.hop
			if oldWrite != nil {
				e.hop = nil
				oldWrite.Abort()
			}
			if oldRead := e.inHop; oldRead != nil && oldRead != oldWrite {
				oldRead.Abort()
			}
			e.inHop = nil
			e.gen = gen
			e.useReadLocked(hop, from, up)
		} else {
			e.replacement = nil
		}
		e.mu.Unlock()
		cancel()
		if err == nil {
			e.keep.Release(from)
			err = e.resend(hop, from)
		}
		e.mu.Lock()
		e.replacement = nil
		switch {
		case err == nil && !e.done:
			if hop.Aborted() {
				e.finishLocked(errAborted)
				e.busy = false
				e.mu.Unlock()
				return
			}
			e.counters.Rebuilds.Add(1)
			e.useWriteLocked(hop)
			if e.eof {
				hop.CloseWrite()
			}
			e.busy = false
			e.mu.Unlock()
			return
		case hop != nil:
			if hop.Aborted() {
				e.finishLocked(errAborted)
				e.busy = false
				e.mu.Unlock()
				return
			}
			if e.inHop == hop {
				e.inHop = nil
			}
			if e.hop == nil && e.inHop == nil {
				e.markOrphanLocked()
			}
			e.cond.Broadcast()
			hop.Abort()
		}
		if errors.Is(err, ErrSessionEnded) {
			// Everything was delivered both ways, the egress's end included,
			// which this end took from the old chain: only the news of it was
			// lost with the chain. What this end holds is still read, then the
			// end.
			e.ended = true
			e.finishLocked(nil)
			e.busy = false
			e.mu.Unlock()
			return
		}
		e.debugLocked("TCP session chain rebuild failed", "err", err, "gen", e.gen, "rerouted", rerouted)
		if errors.Is(err, ErrUnknownSession) || errors.Is(err, ErrLegacy) || errors.Is(err, errNoPath) || errors.Is(err, ErrSessionReset) {
			e.finishLocked(err)
			e.busy = false
			e.mu.Unlock()
			return
		}
		e.mu.Unlock()
		if rerouted {
			// The route changed during the attempt: try the new one now.
			delay = rebuildMin
			continue
		}
		select {
		case <-e.ctx.Done():
		case <-time.After(delay):
		}
		delay = min(2*delay, rebuildMax)
	}
}

func (e *End) trackOpeningHop(hop Hop) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.done {
		e.replacement = hop
		return true
	}
	if e.err != nil {
		hop.AbortSession()
	} else {
		hop.Abort()
	}
	return false
}

func (e *End) waitReplay(gen uint32) {
	delay := rebuildMin
	for {
		e.mu.Lock()
		waiting := !e.done && e.gen == gen && e.hop == nil
		if !waiting {
			e.busy = false
		}
		e.mu.Unlock()
		if !waiting {
			return
		}
		e.askReplay(gen)
		e.counters.ReplayRequests.Add(1)
		select {
		case <-e.ctx.Done():
		case <-time.After(delay):
		}
		delay = min(2*delay, rebuildMax)
	}
}

func (e *End) OnDone(fn func()) {
	e.mu.Lock()
	if e.done {
		e.mu.Unlock()
		fn()
		return
	}
	e.onDone = append(e.onDone, fn)
	e.mu.Unlock()
}

func (e *End) HasUnread() bool {
	e.mu.Lock()
	hop := e.inHop
	e.mu.Unlock()
	if hop == nil {
		return false
	}
	if b, ok := hop.(interface{ Buffered() int }); ok {
		return b.Buffered() > 0
	}
	return false
}

func (e *End) SetReadDeadline(t time.Time) error {
	e.mu.Lock()
	e.readDL = t
	if e.readDLTmr != nil {
		e.readDLTmr.Stop()
		e.readDLTmr = nil
	}
	if !t.IsZero() {
		if d := time.Until(t); d <= 0 {
			e.cond.Broadcast()
		} else {
			e.readDLTmr = time.AfterFunc(d, func() { e.cond.Broadcast() })
		}
	}
	hop := e.inHop
	e.mu.Unlock()
	if hop != nil {
		if dl, ok := hop.(interface{ SetReadDeadline(time.Time) error }); ok {
			return dl.SetReadDeadline(t)
		}
	}
	return nil
}

func (e *End) SetWriteDeadline(t time.Time) error {
	e.mu.Lock()
	e.writeDL = t
	if e.writeDLTmr != nil {
		e.writeDLTmr.Stop()
		e.writeDLTmr = nil
	}
	if !t.IsZero() {
		if d := time.Until(t); d <= 0 {
			e.cond.Broadcast()
		} else {
			e.writeDLTmr = time.AfterFunc(d, func() { e.cond.Broadcast() })
		}
	}
	hop := e.hop
	e.mu.Unlock()
	if hop != nil {
		if dl, ok := hop.(interface{ SetWriteDeadline(time.Time) error }); ok {
			return dl.SetWriteDeadline(t)
		}
	}
	return nil
}

// current waits for a chain; it returns nil once the session ended.
func (e *End) current() Hop {
	e.mu.Lock()
	defer e.mu.Unlock()
	for !e.done && e.hop == nil {
		e.cond.Wait()
	}
	if e.done {
		return nil
	}
	return e.hop
}

func (e *End) errLocked() error {
	if e.err != nil {
		return e.err
	}
	return net.ErrClosed
}

func (e *End) finishLocked(err error) {
	if e.done {
		return
	}
	if debugEnabled() {
		_, file, line, _ := runtime.Caller(1)
		e.debugLocked("TCP session end finished", "err", err, "gen", e.gen, "eof", e.eof, "ended", e.ended, "read", e.read, "at", fmt.Sprintf("%s:%d", filepath.Base(file), line))
	}
	e.done, e.err = true, err
	if e.hop != nil && err != nil {
		e.hop.AbortSession()
	}
	if e.inHop != nil && e.inHop != e.hop && err != nil {
		e.inHop.AbortSession()
	}
	if e.replacement != nil && e.replacement != e.inHop && e.replacement != e.hop && err != nil {
		e.replacement.AbortSession()
	}
	e.keep.close()
	if e.orphanTimer != nil {
		e.orphanTimer.Stop()
		e.orphanTimer = nil
	}
	if e.readDLTmr != nil {
		e.readDLTmr.Stop()
		e.readDLTmr = nil
	}
	if e.writeDLTmr != nil {
		e.writeDLTmr.Stop()
		e.writeDLTmr = nil
	}
	callbacks := e.onDone
	e.onDone = nil
	e.cond.Broadcast()
	e.cancel()
	for _, cb := range callbacks {
		cb()
	}
}

// ReadFrom sends the local connection's bytes on the current chain. A chain
// that fails leaves what it read but did not send for the next one.
func (e *End) ReadFrom(src io.Reader) (int64, error) {
	local := &localSource{conn: src}
	var total int64
	for {
		hop := e.current()
		if hop == nil {
			e.mu.Lock()
			defer e.mu.Unlock()
			return total, e.errLocked()
		}
		e.mu.Lock()
		leftover := e.leftover
		e.leftover = nil
		e.mu.Unlock()
		if len(leftover) > 0 {
			n, err := hop.Write(leftover)
			total += int64(n)
			if err != nil {
				leftover = leftover[n:]
				e.mu.Lock()
				if hop.Aborted() {
					e.finishLocked(errAborted)
					e.mu.Unlock()
					return total, errAborted
				}
				e.leftover = append(leftover, e.leftover...)
				e.failLocked(hop)
				e.mu.Unlock()
				continue
			}
		}
		n, err := hop.ReadFrom(local)
		total += n
		if left := hop.Leftover(); len(left) > 0 {
			e.mu.Lock()
			e.leftover = append(e.leftover, left...)
			e.mu.Unlock()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			return total, os.ErrDeadlineExceeded
		}
		if err == nil {
			return total, nil
		}
		if local.err != nil {
			return total, local.err
		}
		e.mu.Lock()
		if hop.Aborted() {
			e.finishLocked(errAborted)
			e.mu.Unlock()
			return total, errAborted
		}
		e.failLocked(hop)
		e.mu.Unlock()
	}
}

func (e *End) Write(p []byte) (int, error) {
	e.mu.Lock()
	dl := e.writeDL
	e.mu.Unlock()
	if !dl.IsZero() && !time.Now().Before(dl) {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := e.ReadFrom(&onceReader{p: p})
	return int(n), err
}

// CloseWrite ends this end's direction, on every chain from now on.
func (e *End) CloseWrite() error {
	e.mu.Lock()
	e.eof = true
	hop := e.hop
	e.mu.Unlock()
	if hop != nil {
		hop.CloseWrite()
	}
	return nil
}

// input returns the current chain and how many of its next bytes this end
// already delivered.
func (e *End) input() (Hop, uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for !e.done && !e.ended && e.inHop == nil {
		if !e.readDL.IsZero() && !time.Now().Before(e.readDL) {
			return nil, 0, os.ErrDeadlineExceeded
		}
		e.cond.Wait()
	}
	if e.ended {
		return nil, 0, io.EOF
	}
	if e.done {
		return nil, 0, e.errLocked()
	}
	skip := uint64(0)
	if position := e.in + e.inRead; e.read > position {
		skip = e.read - position
	}
	return e.inHop, skip, nil
}

// ReadWindow reports bytes Read can return without waiting.
func (e *End) ReadWindow() (int, error) {
	for {
		hop, skip, err := e.input()
		if err != nil {
			return 0, err
		}
		if skip > 0 && e.discard(hop, skip) != nil {
			continue
		}
		window, ok := hop.(interface{ ReadWindow() (int, error) })
		if !ok {
			return 64 << 10, nil
		}
		n, err := window.ReadWindow()
		if err == nil {
			return n, nil
		}
		if err := e.received(hop, 0, err); err != nil {
			return 0, err
		}
	}
}

func (e *End) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		hop, skip, err := e.input()
		if err != nil {
			return 0, err
		}
		if skip > 0 && e.discard(hop, skip) != nil {
			continue
		}
		n, err := hop.Read(p)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if n > 0 {
				_ = e.received(hop, n, nil)
			}
			return n, os.ErrDeadlineExceeded
		}
		if err := e.received(hop, n, err); err != nil || n > 0 {
			return n, err
		}
	}
}

// discard reads bytes of a newer chain that this end already delivered.
func (e *End) discard(hop Hop, n uint64) error {
	buf := make([]byte, min(n, 64<<10))
	for n > 0 {
		read, err := hop.Read(buf[:min(n, uint64(len(buf)))])
		n -= uint64(read)
		e.mu.Lock()
		if hop == e.inHop {
			e.inRead += uint64(read)
		}
		e.mu.Unlock()
		if err != nil {
			e.received(hop, 0, err)
			return err
		}
	}
	return nil
}

// received accounts a read from hop. It returns io.EOF when the direction
// ended and the reset when the connection was; a failed chain returns nil, so
// the caller reads the next one.
func (e *End) received(hop Hop, n int, err error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Bytes of a chain that was just replaced still reached the caller.
	if hop == e.inHop {
		e.inRead += uint64(n)
	}
	e.read += uint64(n)
	switch {
	case err == nil:
		return nil
	case err == io.EOF && hop.Ended():
		e.ended = true
		return io.EOF
	case hop.Aborted():
		e.finishLocked(errAborted)
		return errAborted
	}
	e.failLocked(hop)
	return nil
}

// Close ends the session once the other end delivered all this end sent;
// until then a failed chain is still rebuilt. Closing before both directions
// ended aborts the session so an unstarted or abandoned end never leaks.
func (e *End) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	if !e.eof || !e.ended {
		e.finishLocked(errAborted)
		e.mu.Unlock()
		return nil
	}
	e.mu.Unlock()
	go func() {
		// Bound tail-delivery wait so a wedged or half-closed peer can never
		// pin retained buffers or session ends indefinitely.
		drainTimer := time.AfterFunc(orphanLifetime, func() {
			e.mu.Lock()
			if !e.done {
				e.finishLocked(errNoPath)
			}
			e.mu.Unlock()
		})
		defer drainTimer.Stop()

		var watched Hop
		e.mu.Lock()
		defer e.mu.Unlock()
		for !e.done {
			_, end := e.keep.bounds()
			if e.eof && e.ended && e.hop != nil && e.hop.PeerDelivered() > end {
				break
			}
			if hop := e.hop; hop != nil && hop != watched {
				watched = hop
				go func(h Hop) {
					select {
					case <-h.Done():
						e.mu.Lock()
						if !e.done && e.hop == h {
							e.failLocked(h)
						}
						e.mu.Unlock()
					case <-e.ctx.Done():
					}
				}(hop)
			}
			e.cond.Wait()
		}
		if !e.done {
			if e.hop != nil {
				e.hop.Close()
			}
			e.finishLocked(nil)
		}
	}()
	return nil
}

// Abort resets the connection: every chain resets it at the other end.
func (e *End) Abort() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.finishLocked(errAborted)
}

// ErrSessionReset is a terminal reset as observed during a chain handshake.
var ErrSessionReset = errors.New("TCP connection reset by peer")

var errAborted = ErrSessionReset

// localSource reads the local connection for a hop's ReadFrom, keeping its
// error apart from the hop's.
type localSource struct {
	conn io.Reader
	err  error
}

func (l *localSource) Read(p []byte) (int, error) {
	n, err := l.conn.Read(p)
	if err != nil && err != io.EOF {
		l.err = err
	}
	return n, err
}

// ReadInto lets a stream take the access stack's bytes into its frames.
func (l *localSource) ReadInto(dst io.Writer) (int, error) {
	reader, ok := l.conn.(interface{ ReadInto(io.Writer) (int, error) })
	if !ok {
		buf := packetbuf.Get(RoomOf(dst, 16<<10))
		defer buf.Release()
		n, err := l.Read(buf.Data)
		if n > 0 {
			dst.Write(buf.Data[:n])
		}
		return n, err
	}
	n, err := reader.ReadInto(dst)
	if err != nil && err != io.EOF {
		l.err = err
	}
	return n, err
}

// RoomOf bounds a read for a ReadInto destination, which may take fewer bytes
// than offered: a stream's frames take only what their credit allows.
func RoomOf(dst io.Writer, limit int) int {
	if room, ok := dst.(interface{ Room() int }); ok {
		return max(1, min(limit, room.Room()))
	}
	return limit
}

type onceReader struct{ p []byte }

func (r *onceReader) Read(p []byte) (int, error) {
	if len(r.p) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.p)
	r.p = r.p[n:]
	return n, nil
}

func (r *onceReader) ReadInto(dst io.Writer) (int, error) {
	if len(r.p) == 0 {
		return 0, io.EOF
	}
	n := min(len(r.p), RoomOf(dst, len(r.p)))
	written, err := dst.Write(r.p[:n])
	r.p = r.p[written:]
	return written, err
}

// RelayHops passes a chain on between two hops at a relay, which keeps no
// session state: it passes on what the far ends delivered, and a reset of the
// connection resets it on both hops. Hops that forward what they receive
// (RelayTo) pass the bytes on without copying them.
func RelayHops(ctx context.Context, up, down Hop) error {
	settled := make(chan struct{}, 1)
	pass := func(to, from Hop) func() {
		return func() {
			to.SetDelivered(from.PeerDelivered())
			select {
			case settled <- struct{}{}:
			default:
			}
		}
	}
	down.OnDelivered(pass(up, down))
	up.OnDelivered(pass(down, up))
	stop := context.AfterFunc(ctx, func() { up.Abort(); down.Abort() })
	defer stop()
	fail := func() {
		if up.Aborted() || down.Aborted() {
			up.AbortSession()
			down.AbortSession()
			return
		}
		up.Abort()
		down.Abort()
	}
	errs := make(chan error, 2)
	copyTo := func(dst, src Hop) {
		var err error
		if relay, ok := src.(interface{ RelayTo(Hop) (int64, error) }); ok {
			_, err = relay.RelayTo(dst)
		} else {
			_, err = relayCopy(dst, src)
		}
		if err == nil {
			err = dst.CloseWrite()
		}
		if err != nil {
			fail()
		}
		errs <- err
	}
	go copyTo(down, up)
	go copyTo(up, down)
	err := errors.Join(<-errs, <-errs)
	// The ends finish the connection once they learn that the other end
	// delivered everything; the hops carry that after both directions ended.
wait:
	for err == nil && !(up.PeerEnded() && down.PeerEnded()) {
		select {
		case <-settled:
		case <-up.Done():
			break wait
		case <-down.Done():
			break wait
		case <-ctx.Done():
			break wait
		}
	}
	up.SetDelivered(down.PeerDelivered())
	down.SetDelivered(up.PeerDelivered())
	up.Close()
	down.Close()
	return err
}

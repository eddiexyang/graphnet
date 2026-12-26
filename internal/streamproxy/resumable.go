package streamproxy

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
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
// send buffer (hop.Keep). Nothing else along the chain keeps bytes, and one
// connection never waits on another's.
const (
	rebuildMin            = 200 * time.Millisecond
	rebuildMax            = 2 * time.Second
	rebuildAttemptTimeout = 3 * time.Second
)

// An end without a working chain this long resets the connection: its
// Network's model.PathLossLifetime (SetOrphanLifetime), this for the default
// failover time otherwise. It counts from when the path was lost, which is
// before the chain failed when the chain waited for its Edge's Links. An
// egress whose ingress answers that the session is gone (Gone) does not wait.
var orphanLifetime = model.PathLossLifetime(model.DefaultFailoverTime)

var ErrUnknownSession = errors.New("egress has no such TCP session")

// ErrRefused is a later node's answer that the target or its next hop is
// unavailable.
var ErrRefused = errors.New("TCP stream target refused")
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
	case wire.ProxyOK, wire.ProxyOKAt:
		return nil
	case wire.ProxyUnknown:
		return ErrUnknownSession
	case wire.ProxyNoRoute:
		return ErrNoRoute
	case wire.ProxyEnded:
		return ErrSessionEnded
	case wire.ProxyHopLimit:
		return ErrHopLimit
	default:
		return ErrRefused
	}
}

// Counters totals session events for an Agent's report.
type Counters struct {
	HopFailures    atomic.Uint64 // chains an end saw fail or reset
	Rebuilds       atomic.Uint64 // chains the ingress opened after one failed
	ReplayRequests atomic.Uint64 // replay requests the egress sent
	Gone           atomic.Uint64 // egress ends finished on their ingress's word that it ended the session
	Resent         atomic.Uint64 // kept bytes sent again on a new chain
	retained       hop.Total     // bytes the ends keep
}

// Retained reports the bytes the Agent's ends keep now.
func (c *Counters) Retained() uint64 { return c.retained.Bytes() }

// OpenChain opens a chain of generation gen whose downstream bytes start at
// down and upstream bytes at up.
// It returns the offset from which the chain carries the downstream bytes:
// what the egress has read when it told, or down.
type OpenChain func(ctx context.Context, gen uint32, down, up uint64) (hop.Hop, uint64, error)

type openingHopKey struct{}

// TrackOpeningHop makes a rebuilding end able to reset its new hop while
// the chain handshake is waiting for the egress's answer.
func TrackOpeningHop(ctx context.Context, h hop.Hop) bool {
	track, ok := ctx.Value(openingHopKey{}).(func(hop.Hop) bool)
	return !ok || track(h)
}

// WatchOpeningUpstream forwards a hop failure during a relay's downstream
// handshake, before RelayHops can take over.
func WatchOpeningUpstream(up, down hop.Hop) func() {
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
// local one. Its writes go to the current chain and are kept until the other
// end received them; its reads come from the chains it holds received bytes
// on, then the current one, without what was already delivered.
type End struct {
	ctx       context.Context
	cancel    context.CancelFunc
	open      OpenChain        // ingress
	askReplay func(gen uint32) // egress
	counters  *Counters
	keep      *hop.Keep

	mu   sync.Mutex
	cond *sync.Cond
	// hop is the write-side chain, published once any kept bytes were resent;
	// inHop is the read-side chain, published as soon as the chain handshake
	// completes so incoming reads never wait behind outgoing resend backpressure.
	hop   hop.Hop
	inHop hop.Hop
	// replacement is a hop being opened or replayed before write installation.
	replacement hop.Hop
	gen         uint32
	nextGen     uint32
	in          uint64 // session offset where the hop's received bytes start
	inRead      uint64 // received bytes read from the hop
	read        uint64 // received bytes delivered to the local connection
	// held are earlier read-side chains, oldest first, with bytes this end
	// received and has not read: the far end dropped them once told, so they
	// are this end's only copy, read before the current chain's.
	held []heldHop
	// reading counts reads from inHop under way outside the lock: bytes
	// they take from a chain being replaced still reach the connection.
	reading  int
	eof      bool // the local connection ended its writes
	ended    bool // the received direction ended
	leftover []byte
	busy     bool
	// attempt cancels the chain being opened, so a route change does not
	// wait for an attempt along the old route; rerouted asks the next
	// attempt to start at once, and retry wakes a rebuild waiting between
	// attempts for it.
	attempt     context.CancelFunc
	rerouted    bool
	retry       chan struct{}
	orphan      time.Time
	orphanTimer *time.Timer
	lifetime    time.Duration // the orphan lifetime, or zero for orphanLifetime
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

// heldHop is a read-side chain that failed or was replaced with bytes still
// to read: its received bytes start at in, and inRead of them were read.
type heldHop struct {
	hop        hop.Hop
	in, inRead uint64
}

func newEnd(parent context.Context, counters *Counters) *End {
	ctx, cancel := context.WithCancel(parent)
	var total *hop.Total
	if counters != nil {
		total = &counters.retained
	}
	e := &End{ctx: ctx, cancel: cancel, keep: hop.NewKeep(total), counters: counters, retry: make(chan struct{}, 1)}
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
func NewEgress(parent context.Context, hop hop.Hop, askReplay func(gen uint32), counters *Counters) *End {
	e := newEnd(parent, counters)
	e.askReplay = askReplay
	e.mu.Lock()
	e.useLocked(hop, 0, 0)
	e.mu.Unlock()
	return e
}

// receivedLocked is the session offset up to which this end received what
// the far end sends: it delivered it or holds it, on a held chain or the
// current one. A new chain carries the bytes from there.
func (e *End) receivedLocked() uint64 {
	received := e.read
	for _, h := range e.held {
		received = max(received, h.in+h.hop.Received())
	}
	if e.inHop != nil {
		received = max(received, e.in+e.inHop.Received())
	}
	return received
}

// retireReadLocked stops reading h, the read-side chain, which failed or is
// replaced and was aborted: what it received and this end did not read yet,
// or its end, is read before the next chain's bytes.
func (e *End) retireReadLocked(h hop.Hop) {
	if h == nil || h != e.inHop {
		return
	}
	e.inHop = nil
	if h.Buffered() > 0 || h.Ended() {
		e.held = append(e.held, heldHop{h, e.in, e.inRead})
		return
	}
	h.DropUnread()
}

// holdLocked tells the read-side chain how much of the connection this end
// still holds on earlier chains, which its window leaves room for.
func (e *End) holdLocked() {
	if e.inHop == nil {
		return
	}
	held := uint64(0)
	for _, h := range e.held {
		held = max(held, h.in+h.hop.Received())
	}
	e.inHop.Hold(held - min(held, e.read))
}

// advanceLocked counts n bytes read from h.
func (e *End) advanceLocked(h hop.Hop, n uint64) {
	switch {
	case h == e.inHop:
		e.inRead += n
	case len(e.held) > 0 && h == e.held[0].hop:
		e.held[0].inRead += n
	}
}

// useReadLocked installs hop as the session's read-side chain starting at in
// and begins outgoing accounting at out before any kept bytes are resent.
func (e *End) useReadLocked(hop hop.Hop, out, in uint64) {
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
	e.holdLocked()
	e.orphan = time.Time{}
	if e.orphanTimer != nil {
		e.orphanTimer.Stop()
		e.orphanTimer = nil
	}
	if !e.readDL.IsZero() {
		_ = hop.SetReadDeadline(e.readDL)
	}
	e.cond.Broadcast()
}

// useWriteLocked publishes hop as the session's write-side chain after any
// kept bytes were resent.
func (e *End) useWriteLocked(hop hop.Hop) {
	hop.SetRetention(e.keep)
	// What the chain delivered before it was in use, as of the bytes sent
	// again on it, frees room for a writer waiting on a full send buffer.
	e.keep.Release(hop.PeerDelivered())
	e.hop = hop
	if !e.writeDL.IsZero() {
		_ = hop.SetWriteDeadline(e.writeDL)
	}
	e.cond.Broadcast()
}

// useLocked makes hop the session's initial chain; its received bytes start at in.
func (e *End) useLocked(hop hop.Hop, out, in uint64) {
	e.useReadLocked(hop, out, in)
	e.useWriteLocked(hop)
}

// resend writes the kept bytes hop lacks starting at out. It runs without the
// lock: the writes wait for the hop's acknowledgements.
func (e *End) resend(h hop.Hop, out uint64) error {
	chunks, ok := e.keep.From(out)
	if !ok {
		base, end := e.keep.Bounds()
		return fmt.Errorf("%w: this end keeps %d to %d, the other needs from %d", ErrUnknownSession, base, end, out)
	}
	defer func() {
		for _, chunk := range chunks {
			chunk.Owner.Release()
		}
	}()
	// A hop that can sends the kept buffers themselves instead of copies.
	for _, chunk := range chunks {
		if e.counters != nil {
			e.counters.Resent.Add(uint64(len(chunk.Data)))
		}
		sent, err := h.WriteKept(chunk)
		if err != nil {
			return err
		}
		if sent {
			continue
		}
		if _, err := h.Write(chunk.Data); err != nil {
			return err
		}
	}
	return nil
}

// Accept takes an egress's newer chain: it carries the upstream bytes from
// up, which this end kept, and its downstream bytes start at down, or with at
// at what this end has read. answer sends the chain's response with that
// offset before any byte is resent.
func (e *End) Accept(hop hop.Hop, gen uint32, down, up uint64, at bool, answer func(from uint64) error) error {
	e.mu.Lock()
	if e.done {
		e.mu.Unlock()
		return ErrUnknownSession
	}
	if gen <= e.gen {
		e.mu.Unlock()
		return ErrStaleGen
	}
	if base, end := e.keep.Bounds(); up < base || up > end {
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
	e.retireReadLocked(e.inHop)
	e.hop, e.gen = nil, gen
	e.replacement = hop
	e.markOrphanLocked(time.Now())
	// A read under way on the replaced chain, now aborted, may still
	// deliver bytes; the answer states where this end stands after it, or
	// the far end would release bytes the new chain is asked to resend.
	for e.reading > 0 && !e.done {
		e.cond.Wait()
	}
	if at {
		down = max(down, e.receivedLocked())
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
			hop.Abort()
			e.retireReadLocked(hop)
		}
		e.markOrphanLocked(time.Now())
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
		e.rerouted = true
		if e.attempt != nil {
			e.attempt()
		}
		select {
		case e.retry <- struct{}{}:
		default:
		}
		return
	}
	if e.hop == nil {
		return
	}
	e.busy = true
	go e.rebuild()
}

// markOrphanLocked starts the end's wait for a working chain, from since,
// when the path was lost, unless it waits already.
func (e *End) markOrphanLocked(since time.Time) {
	if !e.orphan.IsZero() {
		return
	}
	e.orphan = since
	var fire func()
	fire = func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.done || e.orphan.IsZero() {
			return
		}
		if rem := e.orphanLifetimeLocked() - time.Since(e.orphan); rem > 0 {
			e.orphanTimer = time.AfterFunc(rem, fire)
			return
		}
		e.finishLocked(errNoPath)
	}
	e.orphanTimer = time.AfterFunc(max(0, e.orphanLifetimeLocked()-time.Since(since)), fire)
}

// SetOrphanLifetime sets how long the end waits for a working chain before
// it resets the connection. A wait under way counts the new lifetime from
// when the path was lost.
func (e *End) SetOrphanLifetime(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lifetime = d
	if e.done || e.orphan.IsZero() || e.orphanTimer == nil {
		return
	}
	e.orphanTimer.Stop()
	since := e.orphan
	e.orphan = time.Time{}
	e.markOrphanLocked(since)
}

// OrphanLifetime is how long the end waits for a working chain.
func (e *End) OrphanLifetime() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.orphanLifetimeLocked()
}

func (e *End) orphanLifetimeLocked() time.Duration {
	if e.lifetime > 0 {
		return e.lifetime
	}
	return orphanLifetime
}

// Gone ends an egress on its ingress's word that it ended the session: no
// chain will come again. clean is a session the ingress ended with each end
// delivering the other's end; this end then ends cleanly too if both its
// directions ended, and resets the connection otherwise.
func (e *End) Gone(clean bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done || e.open != nil {
		return
	}
	if e.counters != nil {
		e.counters.Gone.Add(1)
	}
	e.debugLocked("TCP session gone at ingress", "clean", clean, "gen", e.gen, "hop", e.hop != nil)
	if clean && e.eof && e.ended {
		if e.hop != nil {
			e.hop.Close()
		}
		e.finishLocked(nil)
		return
	}
	e.finishLocked(errAborted)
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
func (e *End) failLocked(hop hop.Hop) {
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
	e.retireReadLocked(hop)
	if e.hop == nil && e.inHop == nil {
		since := time.Now()
		if lost := hop.PathLostSince(); !lost.IsZero() && lost.Before(since) {
			since = lost
		}
		e.markOrphanLocked(since)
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
		down, _ := e.keep.Bounds()
		up := e.receivedLocked()
		e.mu.Unlock()
		ctx, cancel := context.WithTimeout(e.ctx, rebuildAttemptTimeout)
		e.mu.Lock()
		e.attempt = cancel
		e.mu.Unlock()
		hop, from, err := e.open(context.WithValue(ctx, openingHopKey{}, e.trackOpeningHop), gen, down, up)
		e.mu.Lock()
		e.attempt = nil
		rerouted := e.rerouted
		e.rerouted = false
		select {
		case <-e.retry: // this attempt already saw the change
		default:
		}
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
			e.retireReadLocked(e.inHop)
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
				hop.Abort()
				e.retireReadLocked(hop)
			}
			if e.hop == nil && e.inHop == nil {
				e.markOrphanLocked(time.Now())
			}
			e.cond.Broadcast()
			hop.Abort()
		}
		if errors.Is(err, ErrSessionEnded) {
			// Everything was taken both ways, the egress's end included, which
			// this end took from the old chain: only the news of it was lost
			// with the chain. What this end holds is still read, then the end,
			// which is on the last held chain if any.
			if len(e.held) == 0 {
				e.ended = true
			}
			e.finishLocked(nil)
			e.busy = false
			e.mu.Unlock()
			return
		}
		e.debugLocked("TCP session chain rebuild failed", "err", err, "gen", e.gen, "rerouted", rerouted)
		if errors.Is(err, ErrUnknownSession) || errors.Is(err, errNoPath) || errors.Is(err, ErrSessionReset) {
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
		case <-e.retry:
			// The route changed while waiting: try the new one now.
			delay = rebuildMin
			continue
		}
		delay = min(2*delay, rebuildMax)
	}
}

func (e *End) trackOpeningHop(hop hop.Hop) bool {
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
	held := len(e.held) > 0
	e.mu.Unlock()
	if held {
		return true
	}
	if hop == nil {
		return false
	}
	return hop.Buffered() > 0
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
		return hop.SetReadDeadline(t)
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
		return hop.SetWriteDeadline(t)
	}
	return nil
}

// current waits for a chain; it returns nil once the session ended.
func (e *End) current() hop.Hop {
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
	if err != nil {
		// Nothing reads what this end held any more.
		e.dropHeldLocked()
		for _, h := range []hop.Hop{e.hop, e.inHop, e.replacement} {
			if h != nil {
				h.DropUnread()
			}
		}
	}
	e.keep.Close()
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
func (e *End) input() (hop.Hop, uint64, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for {
		// What earlier chains brought is read first, even once the session
		// finished cleanly: this end holds the only copy of it.
		if len(e.held) > 0 && !e.ended && e.err == nil {
			h := e.held[0]
			skip := uint64(0)
			if position := h.in + h.inRead; e.read > position {
				skip = e.read - position
			}
			e.reading++
			return h.hop, skip, nil
		}
		if e.ended {
			return nil, 0, io.EOF
		}
		if e.done {
			return nil, 0, e.errLocked()
		}
		if e.inHop != nil {
			skip := uint64(0)
			if position := e.in + e.inRead; e.read > position {
				skip = e.read - position
			}
			e.reading++
			return e.inHop, skip, nil
		}
		if !e.readDL.IsZero() && !time.Now().Before(e.readDL) {
			return nil, 0, os.ErrDeadlineExceeded
		}
		e.cond.Wait()
	}
}

// doneReading ends a read input began.
func (e *End) doneReading() {
	e.mu.Lock()
	e.reading--
	e.cond.Broadcast()
	e.mu.Unlock()
}

// ReadWindow reports bytes Read can return without waiting.
func (e *End) ReadWindow() (int, error) {
	for {
		hop, skip, err := e.input()
		if err != nil {
			return 0, err
		}
		if skip > 0 && e.discard(hop, skip) != nil {
			e.doneReading()
			continue
		}
		n, err := hop.ReadWindow()
		if err == nil {
			e.doneReading()
			return n, nil
		}
		err = e.received(hop, 0, err)
		e.doneReading()
		if err != nil {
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
			e.doneReading()
			continue
		}
		n, err := hop.Read(p)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			if n > 0 {
				_ = e.received(hop, n, nil)
			}
			e.doneReading()
			return n, os.ErrDeadlineExceeded
		}
		err = e.received(hop, n, err)
		e.doneReading()
		if err != nil || n > 0 {
			return n, err
		}
	}
}

// discard reads bytes of a newer chain that this end already delivered.
func (e *End) discard(hop hop.Hop, n uint64) error {
	buf := make([]byte, min(n, 64<<10))
	for n > 0 {
		read, err := hop.Read(buf[:min(n, uint64(len(buf)))])
		n -= uint64(read)
		e.mu.Lock()
		e.advanceLocked(hop, uint64(read))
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
func (e *End) received(hop hop.Hop, n int, err error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Bytes of a chain that was just replaced still reached the caller.
	e.advanceLocked(hop, uint64(n))
	e.read += uint64(n)
	held := len(e.held) > 0 && hop == e.held[0].hop
	if held && n > 0 {
		e.holdLocked()
	}
	switch {
	case err == nil:
		return nil
	case err == io.EOF && hop.Ended():
		e.ended = true
		if held {
			e.dropHeldLocked()
		}
		return io.EOF
	case hop.Aborted():
		e.finishLocked(errAborted)
		return errAborted
	}
	if held {
		// All it held was read: the next held chain, or the current one,
		// follows.
		hop.DropUnread()
		e.held = e.held[1:]
		e.holdLocked()
		e.cond.Broadcast()
		return nil
	}
	e.failLocked(hop)
	return nil
}

// dropHeldLocked drops the held chains and what they hold.
func (e *End) dropHeldLocked() {
	for _, h := range e.held {
		h.hop.DropUnread()
	}
	e.held = nil
	e.holdLocked()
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
		// A chain that fails meanwhile makes the end wait for the next one,
		// as any end does: it is rebuilt, or the end resets after its orphan
		// lifetime.
		var watched hop.Hop
		e.mu.Lock()
		defer e.mu.Unlock()
		for !e.done {
			_, end := e.keep.Bounds()
			if e.eof && e.ended && e.hop != nil && e.hop.PeerDelivered() > end {
				break
			}
			if current := e.hop; current != nil && current != watched {
				watched = current
				go func(h hop.Hop) {
					select {
					case <-h.Done():
						e.mu.Lock()
						if !e.done && e.hop == h {
							e.failLocked(h)
						}
						e.mu.Unlock()
					case <-e.ctx.Done():
					}
				}(current)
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
	reader, ok := l.conn.(hop.ReaderInto)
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
	if room, ok := dst.(hop.Roomed); ok {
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
func RelayHops(ctx context.Context, up, down hop.Hop) error {
	settled := make(chan struct{}, 1)
	pass := func(to, from hop.Hop) func() {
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
	copyTo := func(dst, src hop.Hop) {
		var err error
		_, err = src.RelayTo(dst)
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

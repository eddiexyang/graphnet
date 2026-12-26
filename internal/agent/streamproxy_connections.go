package agent

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"slices"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	// Ended sessions are remembered so a late chain cannot start one again.
	sessionTombstone  = 10 * time.Minute
	replayRequestSize = 16 + 4 // session ID, failed generation
	// A replay frame whose generation is one of these is an ingress's answer
	// that it ended the session, cleanly or not. Generations count rebuilds
	// from 0 and never reach them, and a node that predates the answer finds
	// no ingress session of that ID and drops the frame.
	replayGone      = math.MaxUint32
	replayGoneClean = math.MaxUint32 - 1
)

type sessionKey struct {
	network, source model.ID
	conn            streamproxy.SessionID
}

// sessions tracks this Agent's part of resumable TCP sessions. Only the ends
// hold a session; a relay only remembers its chain's request, to check its
// next hop against the routes.
type sessions struct {
	mu       sync.Mutex
	ingress  map[sessionKey]*ingressSession
	relays   map[*relayChain]struct{}
	egress   map[sessionKey]*egressSession
	ended    map[sessionKey]endedSession
	purged   time.Time
	wake     chan struct{}
	counters streamproxy.Counters
	resets   uint64 // relay chains reset for a route change, under mu
	exits    uint64 // connections reset because their gateway changed, under mu
	// gone are the sessions this Agent's ingress ended, keyed as ingress,
	// for answering an egress that still asks for a chain.
	gone       map[sessionKey]goneSession
	gonePurged time.Time
}

type ingressSession struct {
	request streamproxy.Request
	end     *streamproxy.End
	next    model.ID // the current chain's first hop, under sessions.mu
}

type relayChain struct {
	request  streamproxy.Request
	upstream model.ID
	next     model.ID
	up, down hop.Hop
}

type egressSession struct {
	request streamproxy.Request
	ready   chan struct{}
	end     *streamproxy.End // nil when the server could not be reached
}

func (s *sessions) init() {
	s.ingress = map[sessionKey]*ingressSession{}
	s.relays = map[*relayChain]struct{}{}
	s.egress = map[sessionKey]*egressSession{}
	s.ended = map[sessionKey]endedSession{}
	s.gone = map[sessionKey]goneSession{}
	s.wake = make(chan struct{}, 1)
}

// routesChanged schedules a check of every chain against the routes.
func (r *DataPlane) routesChanged() {
	r.forwarding.fire()
	select {
	case r.sessions.wake <- struct{}{}:
	default:
	}
}

// rerouteLoop checks chains on each route change and every second, which
// also catches an Edge that lost its streams.
func (r *DataPlane) rerouteLoop() {
	defer r.wg.Done()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-r.sessions.wake:
		case <-ticker.C:
		}
		r.rerouteSessions()
	}
}

// rerouteSessions moves every chain whose next hop changed: the ingress
// rebuilds its own, a relay resets its part so the ingress rebuilds. Existing
// sessions stay pinned to their original egress while it remains in the
// directory and continues admitting the destination address; only withdrawal
// of source or destination ownership aborts the connection.
func (r *DataPlane) rerouteSessions() {
	state := r.state.Load()
	if state == nil {
		return
	}
	r.sessions.mu.Lock()
	var moved, ended []*ingressSession
	for key, s := range r.sessions.ingress {
		if !state.router.TCPAdmits(s.request.Network, s.request.Source, s.request.From.Addr()) ||
			!state.router.TCPAdmits(s.request.Network, s.request.Destination, s.request.To.Addr()) {
			ended = append(ended, s)
			delete(r.sessions.ingress, key)
			r.sessions.exits++
			continue
		}
		next, local, err := state.router.TCPRoute(tcpConn(s.request), "")
		if err != nil || local || next != s.next || !state.edges.StreamsUp(s.request.Network, next) {
			moved = append(moved, s)
		}
	}
	var endedEgress []*streamproxy.End
	for key, e := range r.sessions.egress {
		if e.end != nil && (!state.router.TCPAdmits(e.request.Network, e.request.Source, e.request.From.Addr()) ||
			!state.router.TCPAdmits(e.request.Network, e.request.Destination, e.request.To.Addr())) {
			endedEgress = append(endedEgress, e.end)
			delete(r.sessions.egress, key)
		}
	}
	var reset []*relayChain
	for c := range r.sessions.relays {
		next, local, err := state.router.TCPRoute(tcpConn(c.request), c.upstream)
		// A relay whose upstream Edge lost its Links resets its part too: its
		// egress then waits for the next chain from then, not from when the
		// upstream stream gives up.
		if err != nil || local || next != c.next || !state.edges.StreamsUp(c.request.Network, next) ||
			!state.edges.StreamsUp(c.request.Network, c.upstream) {
			reset = append(reset, c)
			delete(r.sessions.relays, c)
			r.sessions.resets++
		}
	}
	r.sessions.mu.Unlock()
	for _, s := range ended {
		s.end.Abort()
	}
	for _, end := range endedEgress {
		end.Abort()
	}
	for _, s := range moved {
		s.end.Reroute()
	}
	for _, c := range reset {
		// As RelayHops does: a connection reset on either hop, which may have
		// arrived just before its Edge went, resets it on both.
		if c.up.Aborted() || c.down.Aborted() {
			c.up.AbortSession()
			c.down.AbortSession()
			continue
		}
		c.up.Abort()
		c.down.Abort()
	}
}

// resetBatch keeps the resets of one flush below what an Edge queues.
const resetBatch = 512

// ResetSessions resets the TCP sessions that entered the network here and
// returns once the peers have the resets and the packets sent before the call. A far end that is not told keeps its connection until the
// session's chains time out.
func (r *DataPlane) ResetSessions(ctx context.Context) error {
	state := r.state.Load()
	if state == nil {
		return nil
	}
	r.sessions.mu.Lock()
	var ends []*streamproxy.End
	for _, s := range r.sessions.ingress {
		ends = append(ends, s.end)
	}
	r.sessions.mu.Unlock()
	for batch := range slices.Chunk(ends, resetBatch) {
		for _, end := range batch {
			end.Abort()
		}
		if err := state.edges.Flush(ctx, false); err != nil {
			return err
		}
	}
	return state.edges.Flush(ctx, true)
}

// startSession opens an access connection as a resumable connection to its
// egress, or delivers it here when this node is the egress.
func (r *DataPlane) startSession(ctx context.Context, request streamproxy.Request) (streamproxy.Conn, error) {
	state := r.state.Load()
	if state == nil {
		return nil, net.ErrClosed
	}
	_, local, err := state.router.TCPRoute(tcpConn(request), "")
	if err != nil {
		return nil, r.hopLimit(ctx, state, request, err)
	}
	if local {
		return r.connectLocal(ctx, state, request)
	}
	entry, key, end, err := r.startIngress(ctx, request)
	if err != nil {
		return nil, err
	}
	entry.end = end
	// Only a session entering here as its source Node is asked to replay
	// here, so only it needs a tombstone.
	own := key.source == state.selfID(key.network)
	if testSessionPublishing != nil {
		testSessionPublishing()
	}
	r.sessions.mu.Lock()
	r.sessions.ingress[key] = entry
	r.sessions.mu.Unlock()
	r.setOrphanLifetime(end, request.Network)
	go func() {
		<-end.Done()
		clean := end.Clean()
		r.sessions.mu.Lock()
		delete(r.sessions.ingress, key)
		if own {
			// An egress asks for a chain for up to the path loss lifetime
			// after its own chain failed, which may be that long after this
			// end finished.
			r.sessions.tombstoneLocked(key, entry.request.Destination, clean, time.Now(), 2*r.pathLoss(key.network))
		}
		r.sessions.mu.Unlock()
	}()
	return end, nil
}

// startIngress opens a session's first chain.
func (r *DataPlane) startIngress(ctx context.Context, request streamproxy.Request) (*ingressSession, sessionKey, *streamproxy.End, error) {
	request.Conn = streamproxy.NewSessionID()
	key := sessionKey{request.Network, request.Source, request.Conn}
	entry := &ingressSession{request: request}
	end, err := streamproxy.StartIngress(ctx, func(ctx context.Context, gen uint32, down, up uint64) (hop.Hop, uint64, error) {
		chain := request
		chain.Gen, chain.Down, chain.Up, chain.At = gen, down, up, gen > 0
		// The attempt's first hop is the session's: a route away from it
		// reroutes the session, which cancels the attempt.
		if state := r.state.Load(); state != nil {
			if next, _, err := state.router.TCPRoute(tcpConn(chain), ""); err == nil {
				r.sessions.mu.Lock()
				entry.next = next
				r.sessions.mu.Unlock()
			}
		}
		hop, next, at, err := r.openChain(ctx, chain, "", nil)
		if err == nil {
			r.sessions.mu.Lock()
			entry.next = next
			r.sessions.mu.Unlock()
		}
		return hop, at, err
	}, &r.sessions.counters)
	if end != nil {
		end.SetDebugAttrs("session", request.Conn, "role", "ingress", "from", request.From, "to", request.To)
	}
	return entry, key, end, err
}

// openChain opens the next hop of a chain and returns it with the offset from
// which it carries the downstream bytes: the egress's answer to At, or Down.
func (r *DataPlane) openChain(ctx context.Context, request streamproxy.Request, upstream model.ID, upstreamHop hop.Hop) (hop.Hop, model.ID, uint64, error) {
	state := r.state.Load()
	if state == nil {
		return nil, "", 0, net.ErrClosed
	}
	next, local, err := state.router.TCPRoute(tcpConn(request), upstream)
	if err != nil {
		return nil, "", 0, err
	}
	if local {
		return nil, "", 0, errors.New("TCP session egress is this Agent")
	}
	if err := state.edges.AwaitStreams(ctx, request.Network, next); err != nil {
		return nil, "", 0, err
	}
	h, err := state.edges.OpenStream(ctx, request.Network, next)
	if err != nil {
		return nil, "", 0, err
	}
	if !streamproxy.TrackOpeningHop(ctx, h) {
		return nil, "", 0, net.ErrClosed
	}
	if upstreamHop != nil {
		defer streamproxy.WatchOpeningUpstream(upstreamHop, h)()
		// A relay: each hop may receive what the other may send on, from
		// before the chain carries a byte, so the relay holds only what is in
		// flight.
		h.Pass(upstreamHop)
		upstreamHop.Pass(h)
	}
	request.Hops--
	from := request.Down
	err = streamproxy.During(ctx, h, func() error {
		if err := streamproxy.WriteRequest(h, request); err != nil {
			return err
		}
		var response [wire.ProxyOKAtSize]byte
		if _, err := io.ReadFull(h, response[:1]); err != nil {
			return err
		}
		if response[0] == wire.ProxyOKAt && request.At {
			if _, err := io.ReadFull(h, response[1:]); err != nil {
				return err
			}
			from = binary.BigEndian.Uint64(response[1:])
			if from < request.Down {
				return errors.New("egress resumes before its delivered offset")
			}
			return nil
		}
		return streamproxy.ResponseError(response[0])
	})
	if err != nil {
		if h.Aborted() {
			return nil, "", 0, streamproxy.ErrSessionReset
		}
		h.Abort()
		return nil, "", 0, err
	}
	return h, next, from, nil
}

// chainAnswer is a chain's success response: with the egress's offset when
// the request asked for it.
func chainAnswer(request streamproxy.Request, from uint64) []byte {
	if !request.At {
		return []byte{wire.ProxyOK}
	}
	answer := make([]byte, wire.ProxyOKAtSize)
	answer[0] = wire.ProxyOKAt
	binary.BigEndian.PutUint64(answer[1:], from)
	return answer
}

// noRoute reports a path that is missing for now: no route, or no Link on
// the next Edge.
func noRoute(err error) bool {
	return errors.Is(err, streamproxy.ErrNoRoute) || errors.Is(err, forwarding.ErrUnreachable) || errors.Is(err, link.ErrUnavailable)
}

func chainStatus(err error) byte {
	switch {
	case noRoute(err):
		return wire.ProxyNoRoute
	case errors.Is(err, streamproxy.ErrUnknownSession):
		return wire.ProxyUnknown
	case errors.Is(err, streamproxy.ErrSessionEnded):
		return wire.ProxyEnded
	case errors.Is(err, streamproxy.ErrHopLimit):
		return wire.ProxyHopLimit
	default:
		return wire.ProxyRefused
	}
}

// refuse answers a chain's request with a failure status. The stream closes
// with a reset once this returns, which would discard the unsent status, so
// it ends its write half and waits for the opener to close the stream.
func refuse(ctx context.Context, s streamproxy.Conn, status byte) {
	streamproxy.During(ctx, s, func() error {
		if _, err := s.Write([]byte{status}); err != nil {
			return err
		}
		if err := s.CloseWrite(); err != nil {
			return err
		}
		_, err := io.Copy(io.Discard, s)
		return err
	})
}

// acceptChain serves a chain from remote: it relays it toward the egress, or
// is the egress. It returns when the chain ends.
func (r *DataPlane) acceptChain(parent, ctx context.Context, network, remote model.ID, s hop.Hop, request streamproxy.Request) {
	state := r.state.Load()
	if state == nil {
		refuse(ctx, s, wire.ProxyRefused)
		return
	}
	_, local, err := state.router.TCPRoute(tcpConn(request), remote)
	if err != nil {
		refuse(ctx, s, chainStatus(r.hopLimit(ctx, state, request, err)))
		return
	}
	if local {
		r.acceptEgress(ctx, state, network, remote, s, request)
		return
	}
	down, next, from, err := r.openChain(ctx, request, remote, s)
	if err != nil {
		if errors.Is(err, streamproxy.ErrSessionReset) {
			s.AbortSession()
			return
		}
		refuse(ctx, s, chainStatus(err))
		return
	}
	if err := streamproxy.During(ctx, s, func() error {
		_, err := s.Write(chainAnswer(request, from))
		return err
	}); err != nil {
		if s.Aborted() {
			down.AbortSession()
		} else {
			down.Abort()
		}
		return
	}
	s.Begin(request.Up)
	down.Begin(from)
	c := &relayChain{request: request, upstream: remote, next: next, up: s, down: down}
	r.sessions.mu.Lock()
	r.sessions.relays[c] = struct{}{}
	r.sessions.mu.Unlock()
	streamproxy.RelayHops(parent, s, down)
	r.sessions.mu.Lock()
	delete(r.sessions.relays, c)
	r.sessions.mu.Unlock()
}

func (r *DataPlane) acceptEgress(ctx context.Context, state *runtimeState, network, remote model.ID, hop hop.Hop, request streamproxy.Request) {
	key := sessionKey{network, request.Source, request.Conn}
	r.sessions.mu.Lock()
	now := time.Now()
	if now.Sub(r.sessions.purged) > sessionTombstone {
		r.sessions.purged = now
		for k, e := range r.sessions.ended {
			if now.Sub(e.at) > sessionTombstone {
				delete(r.sessions.ended, k)
			}
		}
	}
	entry := r.sessions.egress[key]
	tombstone, ended := r.sessions.ended[key]
	create := entry == nil && !ended && request.Gen == 0 && request.Down == 0 && request.Up == 0
	if create {
		entry = &egressSession{request: request, ready: make(chan struct{})}
		r.sessions.egress[key] = entry
	}
	r.sessions.mu.Unlock()
	if entry == nil {
		slog.Debug("TCP session unknown at egress", "session", key.conn, "reason", "no session", "gen", request.Gen, "tombstone", ended, "clean", tombstone.clean)
		status := byte(wire.ProxyUnknown)
		if tombstone.clean {
			status = wire.ProxyEnded
		}
		refuse(ctx, hop, status)
		return
	}
	if !create {
		select {
		case <-entry.ready:
		case <-ctx.Done():
			return
		}
		if entry.end == nil {
			slog.Debug("TCP session unknown at egress", "session", key.conn, "reason", "server unreachable", "gen", request.Gen)
			refuse(ctx, hop, wire.ProxyUnknown)
			return
		}
		if entry.end.Gen() >= request.Gen {
			refuse(ctx, hop, wire.ProxyRefused)
			return
		}
		answer := func(from uint64) error {
			_, err := hop.Write(chainAnswer(request, from))
			return err
		}
		if err := entry.end.Accept(hop, request.Gen, request.Down, request.Up, request.At, answer); err != nil {
			hop.Abort()
			return
		}
		<-entry.end.Done()
		return
	}
	defer r.endEgress(key, entry)
	conn, err := r.connectLocal(ctx, state, request)
	if err != nil {
		close(entry.ready)
		refuse(ctx, hop, wire.ProxyRefused)
		return
	}
	if _, err := hop.Write([]byte{wire.ProxyOK}); err != nil {
		close(entry.ready)
		conn.Close()
		return
	}
	end := streamproxy.NewEgress(r.ctx, hop, func(gen uint32) { r.askReplay(key, gen) }, &r.sessions.counters)
	end.SetDebugAttrs("session", key.conn, "role", "egress", "from", request.From, "to", request.To)
	if testSessionPublishing != nil {
		testSessionPublishing()
	}
	// The entry is already published: rerouteSessions reads end under the lock.
	r.sessions.mu.Lock()
	entry.end = end
	r.sessions.mu.Unlock()
	r.setOrphanLifetime(end, request.Network)
	close(entry.ready)
	// The session outlives the chain it came on, and the Edge that chain
	// crossed: a later chain may come on another. Only the Agent ending, or
	// the session ending, stops it.
	streamproxy.Relay(r.ctx, end, conn)
	<-end.Done()
}

func (r *DataPlane) endEgress(key sessionKey, entry *egressSession) {
	r.sessions.mu.Lock()
	defer r.sessions.mu.Unlock()
	if r.sessions.egress[key] == entry {
		delete(r.sessions.egress, key)
	}
	r.sessions.ended[key] = endedSession{at: time.Now(), clean: entry.end != nil && entry.end.Clean()}
}

// endedSession is an egress's tombstone of a session: when it ended, and
// whether each end delivered the other's end.
type endedSession struct {
	at    time.Time
	clean bool
}

// goneSession is an ingress's tombstone of a session it ended: when, the
// egress Node it went to, whether each end delivered the other's end, and how
// long it is kept.
type goneSession struct {
	at          time.Time
	keep        time.Duration
	destination model.ID
	clean       bool
}

// tombstoneLocked remembers an ended ingress session for keep, and forgets
// those kept long enough.
func (s *sessions) tombstoneLocked(key sessionKey, destination model.ID, clean bool, now time.Time, keep time.Duration) {
	if now.Sub(s.gonePurged) > keep {
		s.gonePurged = now
		for k, g := range s.gone {
			if now.Sub(g.at) > g.keep {
				delete(s.gone, k)
			}
		}
	}
	s.gone[key] = goneSession{at: now, keep: keep, destination: destination, clean: clean}
}

// testSessionPublishing, set by tests, runs before a session end is
// published, where a configuration applied would not retime it.
var testSessionPublishing func()

// orphanTimed is a session end's orphan lifetime setting.
type orphanTimed interface{ SetOrphanLifetime(time.Duration) }

// setOrphanLifetime gives a published session end the path loss lifetime of
// the configuration in force. One applied meanwhile retimes the end as well;
// reading the configuration again after setting keeps the newer lifetime.
func (r *DataPlane) setOrphanLifetime(end orphanTimed, network model.ID) {
	for {
		state := r.state.Load()
		if state == nil {
			return
		}
		end.SetOrphanLifetime(state.pathLoss(network))
		if r.state.Load() == state {
			return
		}
	}
}

// pathLoss is the path loss lifetime of network in the configuration in force.
func (r *DataPlane) pathLoss(network model.ID) time.Duration {
	if state := r.state.Load(); state != nil {
		return state.pathLoss(network)
	}
	return model.PathLossLifetime(model.DefaultFailoverTime)
}

// retimeSessions gives the session ends of every network whose failover time
// changed the new path loss lifetime.
func (r *DataPlane) retimeSessions(previous, next *runtimeState) {
	changed := map[model.ID]time.Duration{}
	for _, n := range next.snapshot.Networks {
		if lifetime := next.pathLoss(n.ID); lifetime != previous.pathLoss(n.ID) {
			changed[n.ID] = lifetime
		}
	}
	if len(changed) == 0 {
		return
	}
	var ends []*streamproxy.End
	var lifetimes []time.Duration
	r.sessions.mu.Lock()
	for key, s := range r.sessions.ingress {
		if lifetime, ok := changed[key.network]; ok && s.end != nil {
			ends, lifetimes = append(ends, s.end), append(lifetimes, lifetime)
		}
	}
	for key, s := range r.sessions.egress {
		if lifetime, ok := changed[key.network]; ok && s.end != nil {
			ends, lifetimes = append(ends, s.end), append(lifetimes, lifetime)
		}
	}
	r.sessions.mu.Unlock()
	for i, end := range ends {
		end.SetOrphanLifetime(lifetimes[i])
	}
}

// pathLoss is how long a session end of network waits for a chain: the path
// loss lifetime of its failover time.
func (s *runtimeState) pathLoss(network model.ID) time.Duration {
	for _, n := range s.snapshot.Networks {
		if n.ID == network {
			return model.PathLossLifetime(model.FailoverDuration(n.FailoverTime))
		}
	}
	return model.PathLossLifetime(model.DefaultFailoverTime)
}

// selfID returns this Agent's Node in a network.
func (s *runtimeState) selfID(network model.ID) model.ID {
	for _, n := range s.snapshot.Networks {
		if n.ID == network {
			return n.Self.ID
		}
	}
	return ""
}

// askReplay sends the egress's out-of-band replay request to the ingress
// along the current overlay routes using KindSessionReplay.
func (r *DataPlane) askReplay(key sessionKey, gen uint32) {
	state := r.state.Load()
	if state == nil {
		return
	}
	payload := make([]byte, replayRequestSize)
	copy(payload, key.conn[:])
	binary.BigEndian.PutUint32(payload[16:], gen)
	_ = state.router.SendSessionReplay(r.ctx, key.network, key.source, payload)
}

func (r *DataPlane) handleReplayRequest(network, remoteSource model.ID, payload []byte) {
	if len(payload) != replayRequestSize {
		return
	}
	state := r.state.Load()
	if state == nil {
		return
	}
	self := state.selfID(network)
	if self == "" {
		return
	}
	var conn streamproxy.SessionID
	copy(conn[:], payload)
	gen := binary.BigEndian.Uint32(payload[16:])
	if gen == replayGone || gen == replayGoneClean {
		// The ingress's answer to this Agent's egress.
		var end *streamproxy.End
		r.sessions.mu.Lock()
		if entry := r.sessions.egress[sessionKey{network, remoteSource, conn}]; entry != nil {
			end = entry.end
		}
		r.sessions.mu.Unlock()
		if end != nil {
			end.Gone(gen == replayGoneClean)
		}
		return
	}
	key := sessionKey{network, self, conn}
	r.sessions.mu.Lock()
	entry := r.sessions.ingress[key]
	gone, ended := r.sessions.gone[key]
	if ended && time.Since(gone.at) > gone.keep {
		ended = false
	}
	r.sessions.mu.Unlock()
	switch {
	case entry != nil:
		if entry.request.Destination == remoteSource && entry.end != nil {
			entry.end.RequestReplay(gen)
		}
	case ended && gone.destination == remoteSource:
		// Only a session this Agent ended is answered: one never seen here
		// may be another Node's, or one not registered yet.
		answer := uint32(replayGone)
		if gone.clean {
			answer = replayGoneClean
		}
		reply := make([]byte, replayRequestSize)
		copy(reply, conn[:])
		binary.BigEndian.PutUint32(reply[16:], answer)
		// The handler runs on the Router's receive path, which a send must
		// not hold up.
		go state.router.SendSessionReplay(r.ctx, network, remoteSource, reply)
	}
}

// sessionCounters reports session event totals.
func (r *DataPlane) sessionCounters() map[string]uint64 {
	r.sessions.mu.Lock()
	resets, exits := r.sessions.resets, r.sessions.exits
	r.sessions.mu.Unlock()
	c := &r.sessions.counters
	return map[string]uint64{
		"session_hop_failures":    c.HopFailures.Load(),
		"session_rebuilds":        c.Rebuilds.Load(),
		"session_replay_requests": c.ReplayRequests.Load(),
		"session_gone":            c.Gone.Load(),
		"session_route_resets":    resets,
		"session_exit_resets":     exits,
		"session_retained_bytes":  c.Retained(),
		"session_resent_bytes":    c.Resent.Load(),
	}
}

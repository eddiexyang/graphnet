package link

import (
	"log/slog"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func (l *Link) healthy() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.healthyLocked(time.Now())
}

// Healthy avoids allocating formatted telemetry during connection maintenance.
func (l *Link) Healthy() bool { return l.healthy() }

// heardLocked is when this side last sent a message that the peer confirmed
// receiving, or when the Link started.
func (l *Link) heardLocked() time.Time {
	if l.peerHeard.After(l.started) {
		return l.peerHeard
	}
	return l.started
}

// movedLocked is the later of t and when stream bytes last arrived. Probes
// and their answers travel in order with the stream bytes, behind what either
// side has queued and not yet read, so on a busy Link an answer can take
// longer than the timeout though nothing is wrong. Arriving stream bytes show
// that the peer is alive and that its direction works; they keep arriving only
// while the peer receives this side's acknowledgements, which shows the other
// direction within one stream window. So the Link's deadlines count from the
// last stream bytes, and probes alone decide while it is idle.
func (l *Link) movedLocked(t time.Time) time.Time {
	if seen := l.streamSeen.Load(); seen != 0 {
		if at := time.Unix(0, seen); at.After(t) {
			return at
		}
	}
	return t
}

// sawStream records stream bytes arriving at now.
func (l *Link) sawStream(now time.Time) { l.streamSeen.Store(now.UnixNano()) }

// timeoutLocked is the Link's health timeout. A TCP-backed Link loses no
// message: a dropped segment stalls it until the kernel retransmits, an RTT
// plus at least tcpRTOMin later. The exchange a deadline waits for takes a
// round trip plus up to one of the dialer's heartbeats, so one retransmission
// on top of it must not fail the Link, even when that exceeds the Network's
// failover time.
// SetTiming changes the heartbeat and timeout of a live Link.
func (l *Link) SetTiming(heartbeat, timeout time.Duration) error {
	if err := validTiming(heartbeat, timeout); err != nil {
		return err
	}
	l.mu.Lock()
	changed := l.options.Heartbeat != heartbeat || l.options.Timeout != timeout
	l.options.Heartbeat, l.options.Timeout = heartbeat, timeout
	l.mu.Unlock()
	if changed {
		select {
		case l.retime <- struct{}{}:
		default:
		}
	}
	return nil
}

func (l *Link) timeoutLocked() time.Duration {
	if !l.tcpBacked() {
		return l.options.Timeout
	}
	base := l.options.Timeout
	if l.options.Accepted {
		// An acceptor's peerHeard advances only on the dialer's next heartbeat
		// after a pong arrives, adding one heartbeat cycle to the exchange.
		base += l.options.Heartbeat
	}
	if l.rtt == 0 {
		return base
	}
	needed := 2*l.rtt + tcpRTOMin + l.options.Heartbeat
	if l.options.Accepted {
		needed += l.options.Heartbeat
	}
	return max(base, needed)
}

// Held reports a Link kept open after failing so it can still carry traffic.
func (l *Link) Held() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.held && l.ctx.Err() == nil
}

// usable reports a Link that may carry traffic: healthy, or held as the
// Edge's last path.
func (l *Link) usable() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.healthyLocked(time.Now()) || l.unhealthyLocked()
}

func (l *Link) unhealthyLocked() bool {
	// Keep the selected Link available between its deadline and the health
	// worker recording the failure, and briefly after a clean peer half-close
	// while link-state reroutes off it.
	if l.ctx.Err() != nil || l.isWriteClosed() {
		return false
	}
	return l.held || l.peerClosed.Load() || l.keep.Load() != nil && l.loggedUp.Load() && l.loggedActive.Load()
}

func (l *Link) healthyLocked(now time.Time) bool {
	if l.held || l.sizeFailed || l.peerClosed.Load() || l.draining.Load() {
		return false
	}
	return l.aliveLocked(now)
}

func (l *Link) aliveLocked(now time.Time) bool {
	if l.ctx.Err() != nil || l.unverified {
		return false
	}
	timeout := l.timeoutLocked()
	if l.options.Accepted {
		return !l.peerPing.IsZero() && now.Sub(l.movedLocked(l.peerPing)) < timeout && now.Sub(l.movedLocked(l.heardLocked())) < timeout
	}
	return !l.lastPong.IsZero() && (l.probeSince.IsZero() || now.Sub(l.movedLocked(l.probeSince)) < timeout)
}

// healthLoop also wakes at the health deadline so a missed probe is reflected
// in selection without waiting for the next heartbeat.
func (l *Link) healthLoop() {
	cleanDrain := false
	defer l.wg.Done()
	defer func() {
		if !cleanDrain {
			l.failed()
			l.stop()
		}
	}()
	now := time.Now()
	next := now
	var mtuSeen uint64
	timer := time.NewTimer(0)
	defer timer.Stop()
	finishPeerClosed := func() {
		l.failed()
		grace := min(max(2*l.observedRTT(), 250*time.Millisecond), time.Second)
		graceTimer := time.NewTimer(grace)
		select {
		case <-l.drainCh:
			graceTimer.Stop()
			cleanDrain = true
			l.logDown("draining")
			return
		case <-l.ctx.Done():
			graceTimer.Stop()
			l.logDown("closed")
			return
		case <-graceTimer.C:
		}
		l.startDrain()
		writeTimer := time.NewTimer(time.Second)
		select {
		case <-l.writeDone:
		case <-writeTimer.C:
		case <-l.ctx.Done():
		}
		writeTimer.Stop()
		l.logDown("peer-closed")
	}
	for {
		if l.draining.Load() {
			cleanDrain = true
			l.logDown("draining")
			return
		}
		if l.peerClosed.Load() {
			finishPeerClosed()
			return
		}
		if !l.heartbeat(now) {
			if !l.hold() {
				l.logDown(l.failureReason())
				return
			}
			// Routes move off a held Link when anything else reaches the peer.
			l.failed()
		} else if l.Held() && !l.keepOnFailure() {
			l.logDown("replaced")
			return
		}
		if l.channel.NeedsRekey() {
			l.logDown("rekey")
			return
		}
		if total := l.mtuErrors().Total(); total != mtuSeen {
			mtuSeen = total
			l.record(model.EventMTUError, "")
		}
		l.mu.Lock()
		for !next.After(now) {
			next = next.Add(l.options.Heartbeat)
		}
		wake := next
		if deadline := l.deadlineLocked(); !deadline.IsZero() && deadline.Before(wake) {
			wake = deadline
		}
		l.mu.Unlock()
		timer.Reset(max(time.Until(wake), 0))
		select {
		case <-l.ctx.Done():
			l.logDown("closed")
			return
		case <-l.drainCh:
			cleanDrain = true
			l.logDown("draining")
			return
		case <-l.peerClosedCh:
			finishPeerClosed()
			return
		case <-l.retime:
			// The next probe follows the new heartbeat.
			now = time.Now()
			next = now
		case <-timer.C:
			// A timer reports when it was due, not when this goroutine woke:
			// a probe stamped with that time would add the wake-up delay to
			// its RTT.
			now = time.Now()
		}
	}
}

// deadlineLocked is the earliest time at which heartbeat reports failure, or
// zero when no response is awaited.
func (l *Link) deadlineLocked() time.Time {
	var deadline time.Time
	if l.held {
		return deadline
	}
	earliest := func(t time.Time) {
		if deadline.IsZero() || t.Before(deadline) {
			deadline = t
		}
	}
	timeout := l.timeoutLocked()
	if !l.probeSince.IsZero() {
		earliest(l.movedLocked(l.probeSince).Add(timeout))
	}
	if l.options.Accepted {
		heard := l.started
		if l.peerPing.After(heard) {
			heard = l.peerPing
		}
		earliest(l.movedLocked(heard).Add(timeout))
	}
	if l.options.SizeProbe && !l.sizeSent.IsZero() {
		earliest(l.movedLocked(l.sizeSent).Add(timeout))
	}
	return deadline
}

// expiredLocked reports a Link past its health deadline. Responses arriving
// then are ignored: the Link is closing and must not become healthy again.
func (l *Link) expiredLocked(now time.Time) bool {
	deadline := l.deadlineLocked()
	return !deadline.IsZero() && !now.Before(deadline)
}

func (l *Link) logDown(reason string) {
	wasUp := l.loggedUp.Load()
	slog.Info("link down", l.logAttrs("reason", reason, "was_up", wasUp, "age", time.Since(l.started).Round(time.Second).String(), "rx_bytes", l.rx.Load(), "tx_bytes", l.tx.Load())...)
	if wasUp {
		l.record(model.EventLinkDown, reason)
	}
}

// receivePing records a peer's ping, which is answered unless the Link
// expired: an accepted Link's liveness, and when the ping confirms a newer
// pong of this side's, that this side's messages arrive.
func (l *Link) receivePing(nonce, confirmed uint64, now time.Time) bool {
	l.mu.Lock()
	if l.expiredLocked(now) {
		l.mu.Unlock()
		return false
	}
	if confirmed > l.confirmed {
		l.confirmed, l.peerHeard = confirmed, now
	}
	first := l.options.Accepted && l.peerPing.IsZero() && !l.unverified
	recovered := false
	if l.options.Accepted {
		l.peerPing = now
		// Both directions work again: the peer's pings arrive and confirm
		// this side's pongs.
		recovered = l.recoverLocked(now)
	}
	l.mu.Unlock()
	if first {
		l.logUp()
	}
	if recovered {
		slog.Info("link recovered", l.logAttrs()...)
		l.record(model.EventLinkRecovered, "")
		l.notifyStreamsHealthy()
	}
	return true
}

func (l *Link) recordPong(nonce uint64, now time.Time) {
	l.mu.Lock()
	sent, ok := l.pending[nonce]
	if !ok || l.expiredLocked(now) {
		l.mu.Unlock()
		return
	}
	l.lastPongNonce = max(l.lastPongNonce, nonce)
	first := l.lastPong.IsZero() && !l.options.Accepted && !l.unverified
	sample := now.Sub(sent)
	if l.rtt == 0 {
		l.rtt = sample
	} else {
		l.rtt = (l.rtt*4 + sample) / 5
	}
	l.lastPong, l.probeSince = now, time.Time{}
	delete(l.pending, nonce)
	recovered := l.recoverLocked(now)
	l.mu.Unlock()
	if recovered {
		slog.Info("link recovered", l.logAttrs("rtt_ms", sample.Milliseconds())...)
		l.record(model.EventLinkRecovered, "")
		l.notifyStreamsHealthy()
	}
	// Log outside the lock so probing and selection are not delayed.
	if first {
		l.logUp("rtt_ms", sample.Milliseconds())
	}
}

// logUp logs "link up" once, when the Link first becomes healthy: on its first
// ping exchange, or for a size-probed Link once its probe is also answered.
func (l *Link) logUp(attrs ...any) {
	if l.loggedUp.CompareAndSwap(false, true) {
		slog.Info("link up", l.logAttrs(attrs...)...)
		l.record(model.EventLinkUp, "")
		if up := l.up.Load(); up != nil {
			(*up)()
		}
		l.notifyStreamsHealthy()
	}
}

func (l *Link) notifyStreamsHealthy() {
	if l.streamsReady.Load() {
		l.options.Streams.LinkHealthy(l)
	}
}

func (l *Link) failed() {
	if l.options.Failed != nil {
		l.options.Failed()
	}
}

func (l *Link) keepOnFailure() bool {
	keep := l.keep.Load()
	return keep != nil && (*keep)()
}

// hold keeps a failed Link open while its Edge needs the channel for forwarding.
func (l *Link) hold() bool {
	if !l.loggedUp.Load() || l.ctx.Err() != nil || !l.keepOnFailure() {
		return false
	}
	l.mu.Lock()
	reason := "timeout"
	if l.sizeFailed {
		reason = "probe"
	}
	l.held = true
	if l.sizeFailed {
		l.sizeSent = time.Time{} // retry the full-size probe
	}
	l.mu.Unlock()
	slog.Info("link unhealthy", l.logAttrs("reason", reason)...)
	l.record(model.EventLinkHeld, reason)
	return true
}

// recoverLocked clears held once liveness and any failed size probe recover.
func (l *Link) recoverLocked(now time.Time) bool {
	if !l.held || l.sizeFailed || !l.aliveLocked(now) {
		return false
	}
	if l.options.Accepted && now.Sub(l.heardLocked()) >= l.timeoutLocked() {
		return false
	}
	if !l.probeSince.IsZero() && now.Sub(l.movedLocked(l.probeSince)) >= l.timeoutLocked() {
		return false
	}
	l.held = false
	return true
}

// Only the health worker calls heartbeat. Sampling existing user-byte counters
// avoids adding clocks or synchronization to the packet forwarding hot path.
func (l *Link) heartbeat(now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.pathAcknowledged && now.Sub(l.lastPath) >= time.Second {
		l.sendPathLocked()
		l.lastPath = now
	}
	timeout := l.timeoutLocked()
	for seq, sent := range l.pending {
		if now.Sub(sent) >= timeout {
			delete(l.pending, seq)
			l.lost++
		}
	}
	interval := l.options.Heartbeat
	if l.options.Accepted {
		interval = acceptedProbe
	}
	if l.held {
		// Keep probing without deadlines; an unanswered size probe is
		// resent rather than failing the Link again.
		if l.options.SizeProbe && !l.sizeSent.IsZero() && now.Sub(l.movedLocked(l.sizeSent)) >= timeout {
			l.sizeFailed = true
			l.sizeSent = time.Time{}
		}
		l.sizeProbeLocked(now)
	} else {
		if !l.probeSince.IsZero() && now.Sub(l.movedLocked(l.probeSince)) >= timeout {
			return false
		}
		if !l.sizeProbeLocked(now) {
			return false
		}
		if l.options.Accepted {
			heard := l.started
			if l.peerPing.After(heard) {
				heard = l.peerPing
			}
			// Both directions must work: the dialer's pings arrive, and they
			// confirm that this side's pongs arrive too.
			if now.Sub(l.movedLocked(heard)) >= timeout || now.Sub(l.movedLocked(l.heardLocked())) >= timeout {
				return false
			}
		}
	}
	if !l.lastPing.IsZero() && now.Sub(l.lastPing) < interval {
		return true
	}
	l.nextPing++
	raw := wire.AppendPing(make([]byte, 0, wire.PingSize), l.nextPing, l.lastPongNonce)
	select {
	case l.control <- raw:
		l.pending[l.nextPing] = now
		l.lastPing = now
		if l.probeSince.IsZero() {
			l.probeSince = now
		}
		l.sent++
	default:
	}
	return true
}

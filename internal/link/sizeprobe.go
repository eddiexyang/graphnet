package link

import (
	"log/slog"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Size probes keep a stream Link from carrying traffic until full-size
// segments cross it in both directions. Small pings alone can pass a path that
// drops every full segment, which then stalls the byte stream behind them.
//
// Each side probes on its own and counts a Link as verified only when its own
// probe is answered.
const (
	// sizeProbeInterval re-verifies a Link that is already in use.
	sizeProbeInterval = time.Minute
)

// initSizeProbe holds the Link back until its first probe is answered.
func (l *Link) initSizeProbe() {
	if l.options.SizeProbe {
		l.unverified = true
	}
}

func (l *Link) answerSizeProbe(raw []byte) bool {
	l.mu.Lock()
	on := l.options.SizeProbe
	l.mu.Unlock()
	nonce, reply, err := wire.ParseSizeProbe(raw)
	if !on || err != nil || reply {
		return false
	}
	select {
	case l.control <- wire.AppendSizeProbe(nil, nonce, true):
		return true
	case <-l.ctx.Done():
		return false
	}
}

func (l *Link) receiveSizeProbeReply(raw []byte, now time.Time) bool {
	nonce, reply, err := wire.ParseSizeProbe(raw)
	if err != nil || !reply {
		return false
	}
	l.mu.Lock()
	if !l.options.SizeProbe {
		l.mu.Unlock()
		return false
	}
	if l.sizeSent.IsZero() || nonce != l.sizeNonce || l.expiredLocked(now) {
		l.mu.Unlock()
		return true // a late reply to an expired probe
	}
	// Log the Link up here if its ping exchange already completed.
	alive := l.peerPing
	if !l.options.Accepted {
		alive = l.lastPong
	}
	first := l.unverified && !alive.IsZero()
	rtt := l.rtt
	l.unverified, l.sizeSent, l.sizeVerified = false, time.Time{}, now
	l.sizeFailed = false
	recovered := l.recoverLocked(now)
	l.mu.Unlock()
	if recovered {
		slog.Info("link recovered", l.logAttrs("probe_bytes", wire.SizeProbeSize)...)
		l.record(model.EventLinkRecovered, "")
		l.notifyStreamsHealthy()
	}
	if first {
		l.logUp("rtt_ms", rtt.Milliseconds(), "probe_bytes", wire.SizeProbeSize)
	}
	return true
}

// sizeProbeLocked runs on every heartbeat. It sends a probe while the Link is
// unverified or due for re-verification, and fails the Link once a probe has
// gone unanswered for a timeout.
func (l *Link) sizeProbeLocked(now time.Time) bool {
	if !l.options.SizeProbe {
		return true
	}
	if !l.sizeSent.IsZero() {
		if now.Sub(l.movedLocked(l.sizeSent)) >= l.timeoutLocked() {
			l.sizeFailed = true
			return false
		}
		return true
	}
	if !l.unverified && now.Sub(l.sizeVerified) < sizeProbeInterval {
		return true
	}
	raw := wire.AppendSizeProbe(nil, l.sizeNonce+1, false)
	select {
	case l.control <- raw:
		l.sizeNonce++
		l.sizeSent = now
	default: // retried on the next heartbeat
	}
	return true
}

func (l *Link) failureReason() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.sizeFailed {
		return "probe"
	}
	return "timeout"
}

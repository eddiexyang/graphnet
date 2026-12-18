package link

import (
	"context"
	"sync"

	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// A hole-punched TCP connection carries several Links, so one Link must not
// hold the others back with bytes its reader has not taken. Each side starts
// with 256 KiB of credit; as the receiver takes bytes it grants credit based
// on the underlying TCP connection's receive buffer (SO_RCVBUF) split across
// the Links sharing it, at least 256 KiB, whenever it took half the previous
// window. CREDIT, CLOSE, PING and PONG do not count, so credit can always be
// granted and the Link stays alive.
const (
	creditWindow    = 256 << 10
	creditMaxWindow = 16 << 20
)

type credit struct {
	compact bool
	mu      sync.Mutex
	changed chan struct{} // closed when limit grows
	sent    uint64
	limit   uint64
	// taken counts the bytes received; granted is taken as of the last
	// CREDIT sent, and window is the window size of that grant.
	taken, granted uint64
	window         uint64
	windowFn       func() uint64
	onGrant        func(window uint64)
}

func newCredit(windowFn func() uint64, onGrant func(uint64)) *credit {
	return &credit{changed: make(chan struct{}), limit: creditWindow, window: creditWindow, windowFn: windowFn, onGrant: onGrant}
}

func creditExempt(payload []byte) bool {
	switch payload[0] {
	case wire.MsgCredit, wire.MsgClose, wire.MsgPing, wire.MsgPong:
		return true
	}
	return false
}

func (c *credit) sealedSize(payload []byte) uint64 {
	n := len(payload) + noise.TagSize
	if c.compact && wire.CanCompactIP(payload) {
		n--
	}
	return uint64(n)
}

// take waits until the peer's credit covers the first message, and returns
// how many of payloads, in order, it covers; their bytes count as sent.
func (c *credit) take(ctx context.Context, payloads [][]byte) (int, error) {
	for {
		c.mu.Lock()
		n, sent := 0, c.sent
		for n < len(payloads) {
			if !creditExempt(payloads[n]) {
				if sent+c.sealedSize(payloads[n]) > c.limit {
					break
				}
				sent += c.sealedSize(payloads[n])
			}
			n++
		}
		changed := c.changed
		if n > 0 {
			c.sent = sent
			c.mu.Unlock()
			return n, nil
		}
		c.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// grant applies a CREDIT; a limit never shrinks.
func (c *credit) grant(limit uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if limit > c.limit {
		c.limit = limit
		close(c.changed)
		c.changed = make(chan struct{})
	}
}

// consumed counts a received message and returns the limit to grant when
// another half of the previous window was taken.
func (c *credit) consumed(payload []byte) (uint64, bool) {
	if creditExempt(payload) {
		return 0, false
	}
	c.mu.Lock()
	c.taken += c.sealedSize(payload)
	step := max(uint64(creditWindow/2), c.window/2)
	if c.taken-c.granted < step {
		c.mu.Unlock()
		return 0, false
	}
	win := uint64(creditWindow)
	if c.windowFn != nil {
		if dynamic := c.windowFn(); dynamic > win {
			win = min(dynamic, creditMaxWindow)
		}
	}
	c.granted = c.taken
	c.window = win
	limit := c.taken + win
	onGrant := c.onGrant
	c.mu.Unlock()
	if onGrant != nil {
		onGrant(win)
	}
	return limit, true
}

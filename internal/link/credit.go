package link

import (
	"context"
	"sync"

	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// A hole-punched TCP connection carries several Links, so one Link must not
// hold the others back with bytes its reader has not taken. Each side may
// send sealed message bytes up to a limit the other grants: 256 KiB at first,
// and then what the receiver took plus 256 KiB, granted whenever it took
// another 128 KiB, as yamux grants stream windows. CREDIT, CLOSE, PING and
// PONG do not count, so credit can always be granted and the Link stays
// alive.
const (
	creditWindow = 256 << 10
	creditUpdate = creditWindow / 2
)

type credit struct {
	mu      sync.Mutex
	changed chan struct{} // closed when limit grows
	sent    uint64
	limit   uint64
	// taken counts the bytes received; granted is taken as of the last
	// CREDIT sent.
	taken, granted uint64
}

func newCredit() *credit {
	return &credit{changed: make(chan struct{}), limit: creditWindow}
}

func creditExempt(payload []byte) bool {
	switch payload[0] {
	case wire.MsgCredit, wire.MsgClose, wire.MsgPing, wire.MsgPong:
		return true
	}
	return false
}

func sealedSize(payload []byte) uint64 { return uint64(len(payload) + noise.TagSize) }

// take waits until the peer's credit covers the first message, and returns
// how many of payloads, in order, it covers; their bytes count as sent.
func (c *credit) take(ctx context.Context, payloads [][]byte) (int, error) {
	for {
		c.mu.Lock()
		n, sent := 0, c.sent
		for n < len(payloads) {
			if !creditExempt(payloads[n]) {
				if sent+sealedSize(payloads[n]) > c.limit {
					break
				}
				sent += sealedSize(payloads[n])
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
// another creditUpdate bytes were taken.
func (c *credit) consumed(payload []byte) (uint64, bool) {
	if creditExempt(payload) {
		return 0, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.taken += sealedSize(payload)
	if c.taken-c.granted < creditUpdate {
		return 0, false
	}
	c.granted = c.taken
	return c.taken + creditWindow, true
}

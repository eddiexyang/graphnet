package carrier

import (
	"sync/atomic"
	"time"
)

// MTUErrors counts a connection's messages too large for the path, which
// the kernel refused (EMSGSIZE).
type MTUErrors struct {
	MessageSize uint64
	// Last is when the last one was refused.
	Last time.Time
}

// MTUReporter is a connection that counts its MTU errors.
type MTUReporter interface{ MTUErrors() MTUErrors }

type mtuCounter struct {
	messageSize atomic.Uint64
	last        atomic.Int64
}

func (c *mtuCounter) noteMessageSize() {
	c.messageSize.Add(1)
	c.last.Store(time.Now().UnixNano())
}

func (c *mtuCounter) errors() MTUErrors {
	m := MTUErrors{MessageSize: c.messageSize.Load()}
	if last := c.last.Load(); last != 0 {
		m.Last = time.Unix(0, last)
	}
	return m
}

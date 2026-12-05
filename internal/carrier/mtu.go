package carrier

import (
	"sync/atomic"
	"time"
)

// MTUErrors counts a connection's messages too large for the path: refused
// by the kernel (EMSGSIZE), and QUIC datagrams too large for a packet.
type MTUErrors struct {
	MessageSize, DatagramTooLarge uint64
	// Last is when the last one was refused.
	Last time.Time
}

// MTUReporter is a connection that counts its MTU errors.
type MTUReporter interface{ MTUErrors() MTUErrors }

type mtuCounter struct {
	messageSize, datagramTooLarge atomic.Uint64
	last                          atomic.Int64
}

func (c *mtuCounter) noteMessageSize() {
	c.messageSize.Add(1)
	c.last.Store(time.Now().UnixNano())
}

func (c *mtuCounter) noteDatagramTooLarge() {
	c.datagramTooLarge.Add(1)
	c.last.Store(time.Now().UnixNano())
}

func (c *mtuCounter) errors() MTUErrors {
	m := MTUErrors{MessageSize: c.messageSize.Load(), DatagramTooLarge: c.datagramTooLarge.Load()}
	if last := c.last.Load(); last != 0 {
		m.Last = time.Unix(0, last)
	}
	return m
}

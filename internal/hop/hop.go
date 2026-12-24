package hop

import (
	"io"
	"time"
)

// Hop is one stream of a resumable connection's chain between two Nodes. The
// edge package implements it over mux frames; streamproxy runs connections
// over it.
type Hop interface {
	io.ReadWriteCloser
	CloseWrite() error
	io.ReaderFrom
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
	// Buffered is the received bytes not yet read.
	Buffered() int
	// ReadWindow waits for received bytes and returns how many a Read may take.
	ReadWindow() (int, error)
	// WriteKept sends kept bytes from the buffer that holds them, or reports
	// false when it cannot and the caller writes a copy.
	WriteKept(Kept) (bool, error)
	// RelayTo copies everything this hop receives to dst, as a relay does.
	RelayTo(dst Hop) (int64, error)

	// Begin starts the connection's accounting: send is the connection offset
	// of the next byte written.
	Begin(send uint64)
	// DeliverLocal makes this hop an end's: what it received is the end's
	// from then on, kept across chains until read, and the far end learns how
	// far it received and drops what it keeps up to there. SetDelivered
	// reports a relay's far end instead.
	DeliverLocal()
	SetDelivered(e uint64)
	// PeerDelivered is how far the far end took what this hop sends: what
	// this end no longer keeps.
	PeerDelivered() uint64
	OnDelivered(notify func())
	// Received is how many bytes this hop received. Hold reports n bytes of
	// the connection that its end still holds from earlier hops; the hop's
	// window leaves room for those only. DropUnread drops what a hop that
	// failed received and was not read.
	Received() uint64
	Hold(n uint64)
	DropUnread()
	// Pass makes this hop a relay's: what it receives goes on to dst, so its
	// window is what dst may send and the relay holds only what is in flight.
	// RelayTo passes too; a relay passes before its chain carries bytes.
	Pass(dst Hop)
	// PeerEnded reports that the far end took all this hop sent, its end
	// included. Done is closed once the hop failed or finished.
	PeerEnded() bool
	Done() <-chan struct{}
	// PathLostSince is when the hop's Edge lost its last healthy Link, or
	// zero while it has one: the hop waits for one since then.
	PathLostSince() time.Time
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

// ReaderInto is a source that writes what it reads straight into dst, such
// as a hop's frames, instead of through a buffer of its own.
type ReaderInto interface {
	ReadInto(dst io.Writer) (int, error)
}

// Roomed is a destination that takes at most Room bytes in one write.
type Roomed interface {
	Room() int
}

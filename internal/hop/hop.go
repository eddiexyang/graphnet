package hop

import (
	"io"
	"time"
)

// Hop is one stream of a resumable connection's chain between two Nodes. The
// edge package implements it over mux frames and over native QUIC streams;
// streamproxy runs connections over it.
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

// ReaderInto is a source that writes what it reads straight into dst, such
// as a hop's frames, instead of through a buffer of its own.
type ReaderInto interface {
	ReadInto(dst io.Writer) (int, error)
}

// Roomed is a destination that takes at most Room bytes in one write.
type Roomed interface {
	Room() int
}

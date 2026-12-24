package streamproxy

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// An egress writing on a hop can be the first to see the peer reset after
// the reverse direction finished. Its send buffer must be released.
func TestPeerResetWhileWritingReleasesKeep(t *testing.T) {
	counters := &Counters{}
	testHop := &writeResetHop{}
	replay := make(chan struct{}, 1)
	end := NewEgress(context.Background(), testHop, func(uint32) {
		select {
		case replay <- struct{}{}:
		default:
		}
	}, counters)
	t.Cleanup(end.Abort)
	end.mu.Lock()
	end.ended = true
	end.mu.Unlock()

	result := make(chan error, 1)
	go func() {
		_, err := end.Write([]byte("payload"))
		result <- err
	}()
	select {
	case err := <-result:
		if !errors.Is(err, errAborted) {
			t.Fatalf("write error = %v, want session reset", err)
		}
	case <-replay:
		t.Fatal("peer reset caused a replay request")
	case <-time.After(time.Second):
		t.Fatal("write did not return after the peer reset")
	}
	if got := counters.retained.Bytes(); got != 0 {
		t.Fatalf("reset left %d bytes retained", got)
	}
}

type writeResetHop struct {
	chunkHop
	keep *hop.Keep
}

func (h *writeResetHop) SetRetention(keep *hop.Keep) { h.keep = keep }
func (*writeResetHop) Aborted() bool                 { return true }

func (h *writeResetHop) ReadFrom(r io.Reader) (int64, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	h.keep.Add(data, nil, 0)
	return int64(len(data)), io.ErrClosedPipe
}

// chunkHop holds received chunks as a mux stream's hop does.
type chunkHop struct {
	mu     sync.Mutex
	chunks []*packetbuf.Buffer
	done   chan struct{}
}

func (h *chunkHop) TakeChunk() ([]byte, *packetbuf.Buffer, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.chunks) == 0 {
		return nil, nil, io.EOF
	}
	b := h.chunks[0]
	h.chunks = h.chunks[1:]
	return b.Data, b, nil
}

func (h *chunkHop) Buffered() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, b := range h.chunks {
		n += len(b.Data)
	}
	return n
}

func (h *chunkHop) Read(p []byte) (int, error) {
	data, owner, err := h.TakeChunk()
	if err != nil {
		return 0, err
	}
	defer owner.Release()
	return copy(p, data), nil
}

func (h *chunkHop) Write(p []byte) (int, error)         { return len(p), nil }
func (h *chunkHop) ReadFrom(r io.Reader) (int64, error) { return io.Copy(io.Discard, r) }
func (h *chunkHop) Close() error                        { return nil }
func (h *chunkHop) CloseWrite() error                   { return nil }
func (h *chunkHop) Begin(uint64)                        {}
func (h *chunkHop) DeliverLocal()                       {}
func (h *chunkHop) SetDelivered(uint64)                 {}
func (h *chunkHop) PeerDelivered() uint64               { return 0 }
func (h *chunkHop) OnDelivered(func())                  {}
func (h *chunkHop) PeerEnded() bool                     { return false }
func (h *chunkHop) Done() <-chan struct{}               { return h.done }
func (h *chunkHop) Received() uint64                    { return 0 }
func (h *chunkHop) Hold(uint64)                         {}
func (h *chunkHop) DropUnread()                         {}
func (h *chunkHop) Pass(hop.Hop)                        {}
func (h *chunkHop) SetRetention(*hop.Keep)              {}
func (h *chunkHop) Leftover() []byte                    { return nil }
func (h *chunkHop) Ended() bool                         { return false }
func (h *chunkHop) Aborted() bool                       { return false }
func (h *chunkHop) PathLostSince() time.Time            { return time.Time{} }
func (h *chunkHop) Abort()                              {}
func (h *chunkHop) AbortSession()                       {}
func (h *chunkHop) SetReadDeadline(time.Time) error     { return nil }
func (h *chunkHop) SetWriteDeadline(time.Time) error    { return nil }
func (h *chunkHop) ReadWindow() (int, error)            { return 64 << 10, nil }
func (h *chunkHop) WriteKept(hop.Kept) (bool, error)    { return false, nil }
func (h *chunkHop) RelayTo(dst hop.Hop) (int64, error)  { return relayCopy(dst, h) }

// gatedHop is a chain whose next read waits for release, then returns n
// bytes, as a read under way on a chain being replaced does.
type gatedHop struct {
	chunkHop
	entered, release chan struct{}
	n                int
}

func (h *gatedHop) Read(p []byte) (int, error) {
	close(h.entered)
	<-h.release
	return h.n, nil
}

// When a newer chain arrives while this end is reading from the old one,
// the answer counts the bytes that read still delivers: otherwise the far
// end, which learns of their delivery on the old chain, releases bytes the
// new chain is asked to resend.
func TestAcceptAnswersAfterAReadOnTheReplacedChain(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	old := &gatedHop{chunkHop: chunkHop{done: make(chan struct{})}, entered: make(chan struct{}), release: make(chan struct{}), n: 100}
	e := NewEgress(ctx, old, func(uint32) {}, &Counters{})
	defer e.Abort()
	read := make(chan int, 1)
	go func() {
		n, _ := e.Read(make([]byte, 256))
		read <- n
	}()
	<-old.entered
	answered := make(chan uint64, 1)
	accepted := make(chan error, 1)
	go func() {
		accepted <- e.Accept(&chunkHop{done: make(chan struct{})}, 1, 0, 0, true, func(from uint64) error {
			answered <- from
			return nil
		})
	}()
	select {
	case from := <-answered:
		t.Fatalf("answered %d while a read on the replaced chain was under way", from)
	case <-time.After(50 * time.Millisecond):
	}
	close(old.release)
	if n := <-read; n != 100 {
		t.Fatalf("the read delivered %d bytes", n)
	}
	select {
	case from := <-answered:
		if from != 100 {
			t.Fatalf("answered %d, not the 100 bytes delivered", from)
		}
	case <-ctx.Done():
		t.Fatal("no answer")
	}
	if err := <-accepted; err != nil {
		t.Fatal(err)
	}
}

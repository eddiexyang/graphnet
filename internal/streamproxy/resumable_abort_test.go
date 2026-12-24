package streamproxy

import (
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
)

type abortTestHop struct {
	chunkHop
	peerAborted bool
	finished    chan bool
	done        chan struct{}
	once        sync.Once
}

func newAbortTestHop(peerAborted bool) *abortTestHop {
	return &abortTestHop{
		peerAborted: peerAborted,
		finished:    make(chan bool, 1),
		done:        make(chan struct{}),
	}
}

func (h *abortTestHop) Done() <-chan struct{} { return h.done }
func (h *abortTestHop) Received() uint64      { return 0 }
func (h *abortTestHop) Hold(uint64)           {}
func (h *abortTestHop) DropUnread()           {}
func (h *abortTestHop) Pass(hop.Hop)          {}
func (h *abortTestHop) Aborted() bool         { return h.peerAborted }
func (h *abortTestHop) Abort()                { h.stop(false) }
func (h *abortTestHop) AbortSession()         { h.stop(true) }
func (h *abortTestHop) stop(reset bool) {
	h.once.Do(func() {
		h.finished <- reset
		close(h.done)
	})
}
func (h *abortTestHop) ReadFrom(io.Reader) (int64, error) {
	return 0, io.ErrClosedPipe
}

func TestReadFromEndsOnPeerSessionReset(t *testing.T) {
	counters := &Counters{}
	testHop := newAbortTestHop(true)
	replayed := make(chan struct{}, 1)
	e := NewEgress(t.Context(), testHop, func(uint32) {
		select {
		case replayed <- struct{}{}:
		default:
		}
	}, counters)
	defer e.Abort()

	_, err := e.ReadFrom(&onceReader{p: []byte("payload")})
	if !errors.Is(err, errAborted) {
		t.Fatalf("ReadFrom error = %v, want %v", err, errAborted)
	}
	select {
	case <-e.Done():
	default:
		t.Fatal("peer reset on ReadFrom left the egress open")
	}
	select {
	case <-replayed:
		t.Fatal("peer reset on ReadFrom requested replay instead of ending")
	default:
	}
	ends := counters.retained.Ends()
	if ends != 0 {
		t.Fatalf("retained ends = %d, want 0", ends)
	}
}

func TestCloseBeforeBothDirectionsEndedAbortsSession(t *testing.T) {
	counters := &Counters{}
	testHop := newAbortTestHop(false)
	end, err := StartIngress(t.Context(), func(_ context.Context, _ uint32, _, _ uint64) (hop.Hop, uint64, error) {
		return testHop, 0, nil
	}, counters)
	if err != nil {
		t.Fatal(err)
	}
	if err := end.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-end.Done():
	default:
		t.Fatal("Close before both directions ended left the session open")
	}
	select {
	case reset := <-testHop.finished:
		if !reset {
			t.Fatal("Close before both directions ended sent testHop abort, want session reset")
		}
	default:
		t.Fatal("Close before both directions ended did not abort hop")
	}
	ends := counters.retained.Ends()
	if ends != 0 {
		t.Fatalf("retained ends = %d, want 0", ends)
	}
}

func TestEgressOrphanExpiresAfterFailLocked(t *testing.T) {
	prev := orphanLifetime
	orphanLifetime = 50 * time.Millisecond
	t.Cleanup(func() { orphanLifetime = prev })

	counters := &Counters{}
	testHop := newAbortTestHop(false)
	e := NewEgress(t.Context(), testHop, func(uint32) {}, counters)
	defer e.Abort()

	// Trigger failLocked (hop failure without peer session reset).
	e.RequestReplay(0)

	select {
	case <-e.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("egress session leaked past orphanLifetime after failLocked")
	}
	ends := counters.retained.Ends()
	if ends != 0 {
		t.Fatalf("retained ends = %d, want 0", ends)
	}
}

func TestCloseAfterBothDirectionsEndedReleasesOnHopAbort(t *testing.T) {
	counters := &Counters{}
	testHop := newAbortTestHop(true)
	e := NewEgress(t.Context(), testHop, func(uint32) {}, counters)
	e.keep.Add([]byte("tail-bytes"), nil, 0)
	e.mu.Lock()
	e.eof, e.ended = true, true
	e.mu.Unlock()

	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	// Peer resets the hop while End.Close is waiting for PeerDelivered > end.
	testHop.AbortSession()

	select {
	case <-e.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("End.Close leaked after both directions ended and testHop aborted")
	}
	if got := counters.Retained(); got != 0 {
		t.Fatalf("retained bytes = %d, want 0", got)
	}
	ends := counters.retained.Ends()
	if ends != 0 {
		t.Fatalf("retained ends = %d, want 0", ends)
	}
}

// A closed end waits on a working chain for the far end to take its tail as
// long as that takes, as a TCP connection waits on a slow reader.
func TestCloseAfterBothDirectionsEndedWaitsOnLiveChain(t *testing.T) {
	counters := &Counters{}
	testHop := newAbortTestHop(false)
	e := NewEgress(t.Context(), testHop, func(uint32) {}, counters)
	defer e.Abort()
	e.SetOrphanLifetime(50 * time.Millisecond)
	e.keep.Add([]byte("tail-bytes"), nil, 0)
	e.mu.Lock()
	e.eof, e.ended = true, true
	e.mu.Unlock()

	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.Done():
		t.Fatal("End.Close gave up a working chain the far end had not taken the tail from")
	case <-time.After(300 * time.Millisecond):
	}
}

// A closed end whose chain fails waits for the next one like any end, and
// resets the connection after its orphan lifetime.
func TestCloseAfterBothDirectionsEndedOrphansOnChainFailure(t *testing.T) {
	counters := &Counters{}
	testHop := newAbortTestHop(false)
	e := NewEgress(t.Context(), testHop, func(uint32) {}, counters)
	e.SetOrphanLifetime(50 * time.Millisecond)
	e.keep.Add([]byte("tail-bytes"), nil, 0)
	e.mu.Lock()
	e.eof, e.ended = true, true
	e.mu.Unlock()

	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	testHop.Abort() // the chain fails without resetting the session
	select {
	case <-e.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("End.Close leaked past its orphan lifetime after its chain failed")
	}
	if e.Clean() {
		t.Fatal("an end whose chain failed before the far end took its tail ended cleanly")
	}
	if got := counters.Retained(); got != 0 {
		t.Fatalf("retained bytes = %d, want 0", got)
	}
	if ends := counters.retained.Ends(); ends != 0 {
		t.Fatalf("retained ends = %d, want 0", ends)
	}
}

type stalledWriteHop struct {
	abortTestHop
	inReader    io.Reader
	writeGate   chan struct{}
	writeCalled chan struct{}
	callOnce    sync.Once
}

func (h *stalledWriteHop) Read(p []byte) (int, error) {
	return h.inReader.Read(p)
}

func (h *stalledWriteHop) Write(p []byte) (int, error) {
	h.callOnce.Do(func() { close(h.writeCalled) })
	select {
	case <-h.writeGate:
		return len(p), nil
	case <-h.done:
		return 0, io.ErrClosedPipe
	}
}

func TestAcceptReadsWhileResendBackpressured(t *testing.T) {
	counters := &Counters{}
	gen0 := newAbortTestHop(false)
	e := NewEgress(t.Context(), gen0, func(uint32) {}, counters)
	defer e.Abort()

	// Retain unacknowledged outgoing bytes so Accept's resend must write them.
	e.keep.Add([]byte("kept-downstream"), nil, 0)

	inR, inW := io.Pipe()
	defer inW.Close()
	gen1 := &stalledWriteHop{
		abortTestHop: *newAbortTestHop(false),
		inReader:     inR,
		writeGate:    make(chan struct{}),
		writeCalled:  make(chan struct{}),
	}

	acceptDone := make(chan error, 1)
	go func() {
		acceptDone <- e.Accept(gen1, 1, 0, 0, true, func(uint64) error { return nil })
	}()

	select {
	case <-gen1.writeCalled:
	case <-time.After(2 * time.Second):
		t.Fatal("Accept did not enter resend Write")
	}

	// Feed incoming data on gen1 while outgoing resend is still backpressured.
	want := "upstream-live"
	go func() { _, _ = inW.Write([]byte(want)) }()

	buf := make([]byte, len(want))
	readDone := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(e, buf)
		readDone <- err
	}()

	select {
	case err := <-readDone:
		if err != nil {
			t.Fatalf("ReadFull during backpressured resend: %v", err)
		}
		if string(buf) != want {
			t.Fatalf("Read = %q, want %q", buf, want)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("End.Read blocked behind outgoing resend backpressure")
	}

	close(gen1.writeGate)
	if err := <-acceptDone; err != nil {
		t.Fatalf("Accept error: %v", err)
	}
}

package edge

import (
	"io"
	"testing"
	"time"
)

// bufferedPair connects a pair whose Links' kernel receive buffers are budget
// bytes, and runs both Edges' maintenance as their schedulers would.
func bufferedPair(t *testing.T, budget int) *muxPair {
	t.Helper()
	p := newMuxPair(t)
	window := func() (int, bool) { return budget, true }
	p.a.receiveWindow, p.b.receiveWindow = window, window
	p.connect(t, true)
	waitFor(t, "streams", p.a.Available)
	p.runSchedulers()
	return p
}

// configure sets the window an Agent configures, as Options.StreamWindow does.
func (m *mux) configure(window uint64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.configured = window
	m.refreshWindowLocked()
}

// openStream opens a stream as Open does, without its first
// acknowledgement.
func (p *muxPair) openStream() *muxStream {
	p.a.mu.Lock()
	defer p.a.mu.Unlock()
	s := p.a.newStreamLocked(p.a.next)
	p.a.next += 2
	return s
}

// One stream may have as much in flight as the Link's buffer allows, past the
// fixed window of streams without it.
func TestMuxStreamUsesTheWholeBuffer(t *testing.T) {
	const budget = 3 * muxWindow / 2
	p := bufferedPair(t, budget)
	s := p.openStream()
	go s.Write(make([]byte, 2*budget))
	r := p.accept(t)
	if _, err := io.ReadFull(r, make([]byte, 1<<20)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the sender to pass the fixed window", func() bool {
		p.a.mu.Lock()
		defer p.a.mu.Unlock()
		return s.sendNext > 1<<20+muxWindow
	})
}

// A relay is set up while the next hop's acknowledgements already arrive:
// neither order loses the credit, and (under -race) they share no unlocked
// state.
func TestMuxPassWhileCreditGrows(t *testing.T) {
	up, down := newMuxPair(t), newMuxPair(t)
	up.connect(t, true)
	down.connect(t, true)
	waitFor(t, "streams", func() bool { return up.a.Available() && down.a.Available() })
	for _, ackFirst := range []bool{true, false} {
		from, to := up.openStream(), down.openStream()
		const limit = 1 << 20
		delay := func(late bool) {
			if late {
				time.Sleep(20 * time.Millisecond)
			}
		}
		// The delays order the two without synchronizing them, so the race
		// detector sees any access outside the lock.
		done := make(chan struct{}, 2)
		go func() { delay(!ackFirst); down.a.receiveAck(to.id, 0, limit, 0, 0, false); done <- struct{}{} }()
		go func() { delay(ackFirst); from.Pass(to); done <- struct{}{} }()
		<-done
		<-done
		up.a.mu.Lock()
		window, due := from.windowLocked(), from.ackDue || from.advertised == limit
		up.a.mu.Unlock()
		if window != limit || !due {
			t.Fatalf("ack first %v: the relay's window is %d (announced or due: %v), want %d", ackFirst, window, due, limit)
		}
	}
}

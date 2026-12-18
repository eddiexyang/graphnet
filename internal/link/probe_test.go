package link

import (
	"bytes"
	"context"
	"encoding/binary"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Exercise real probe/liveness state transitions with a clock supplied by the
// test; no sockets, goroutines, sleeps or deployed peers are needed.
func TestProbesAndFailover(t *testing.T) {
	o := (Options{}).defaults()
	h := o.Heartbeat
	newLink := func() *Link {
		return &Link{ctx: context.Background(), options: o, pathAcknowledged: true, control: make(chan []byte, 8), pending: map[uint64]time.Time{}}
	}
	start := time.Unix(1000, 0)
	reply := func(l *Link, now time.Time) {
		t.Helper()
		select {
		case raw := <-l.control:
			l.recordPong(binary.BigEndian.Uint64(raw[1:]), now.Add(time.Millisecond))
		default:
			t.Fatal("expected probe")
		}
	}
	// An idle Link is probed every heartbeat, like a busy one.
	l := newLink()
	for tick := 0; tick < 60; tick++ {
		now := start.Add(time.Duration(tick) * h)
		if !l.heartbeat(now) {
			t.Fatal("healthy idle link expired")
		}
		reply(l, now)
		if !l.healthyLocked(now.Add(2 * time.Millisecond)) {
			t.Fatal("healthy link marked offline between probes")
		}
	}
	if l.sent != 60 {
		t.Fatalf("probes = %d, want one per heartbeat", l.sent)
	}
	// A valid retry response restores health after a lost probe.
	l = newLink()
	l.heartbeat(start)
	reply(l, start)
	l.heartbeat(start.Add(h))
	l.heartbeat(start.Add(2 * h))
	l.recordPong(l.nextPing, start.Add(2*h+time.Millisecond))
	if now := start.Add(2*h + o.Timeout); !l.heartbeat(now) || !l.healthyLocked(now) {
		t.Fatal("lost probe caused failure despite a valid retry reply")
	}
	// An unrecognized pong cannot prevent failure, which comes one timeout
	// after the first unanswered probe.
	l = newLink()
	l.heartbeat(start)
	reply(l, start)
	last := int(o.Timeout/h) + 1
	var now time.Time
	for tick := 1; tick <= last; tick++ {
		now = start.Add(time.Duration(tick) * h)
		l.recordPong(999, now)
		alive := l.heartbeat(now)
		if alive != (tick < last) {
			t.Fatalf("liveness at tick %d = %v", tick, alive)
		}
	}
	if l.healthyLocked(now) || l.sent != uint64(last) {
		t.Fatal("failed link remained healthy or was not probed every heartbeat")
	}
	// Initial admission must still require a reply and expire after one timeout.
	l = newLink()
	l.heartbeat(start)
	if l.healthyLocked(start) || l.heartbeat(start.Add(o.Timeout)) {
		t.Fatal("unresponsive initial link survived")
	}
}

// The accepting side relies on the dialer's pings for liveness and probes
// only to sample RTT, halving steady per-Link heartbeat traffic.
func TestAcceptedLinkLiveness(t *testing.T) {
	o := (Options{Accepted: true}).defaults()
	h := o.Heartbeat
	start := time.Unix(1000, 0)
	newLink := func() *Link {
		return &Link{ctx: context.Background(), options: o, pathAcknowledged: true, control: make(chan []byte, 8), pending: map[uint64]time.Time{}, started: start}
	}
	answer := func(l *Link, now time.Time) {
		select {
		case raw := <-l.control:
			l.recordPong(binary.BigEndian.Uint64(raw[1:]), now.Add(time.Millisecond))
		default:
		}
	}
	l := newLink()
	var now time.Time
	for tick := 0; tick < 60; tick++ {
		now = start.Add(time.Duration(tick) * h)
		// The dialer's ping confirms the pong for its previous one.
		l.receivePing(uint64(tick+1), uint64(tick), now)
		if !l.heartbeat(now) || !l.healthyLocked(now.Add(time.Millisecond)) {
			t.Fatalf("pinged accepted link unhealthy at tick %d", tick)
		}
		answer(l, now)
	}
	if want := uint64(60 * h / acceptedProbe); l.sent != want || l.rtt == 0 {
		t.Fatalf("accepted probes = %d, rtt = %v; want %d RTT samples", l.sent, l.rtt, want)
	}
	// Liveness ends within one timeout after the dialer's last ping, which
	// confirmed this side's pong of one heartbeat earlier.
	silent := now
	if !l.heartbeat(silent.Add(o.Timeout-h-time.Millisecond)) || l.heartbeat(silent.Add(o.Timeout)) || l.healthyLocked(silent.Add(o.Timeout)) {
		t.Fatal("accepted link outlived its silent dialer")
	}
	// A dialer that never pings cannot keep an accepted link, even if the
	// accepting side's own RTT probe is answered.
	l = newLink()
	l.heartbeat(start)
	answer(l, start)
	if l.healthyLocked(start.Add(time.Second)) || l.heartbeat(start.Add(o.Timeout)) {
		t.Fatal("accepted link survived without dialer pings")
	}
}

// An accepted Link whose own messages stop arriving fails within one timeout,
// although the dialer's pings still arrive: they stop confirming its pongs.
func TestAcceptedLinkDetectsOneWayLoss(t *testing.T) {
	o := (Options{Accepted: true}).defaults()
	h := o.Heartbeat
	start := time.Unix(1000, 0)
	l := &Link{ctx: context.Background(), options: o, pathAcknowledged: true, control: make(chan []byte, 8), pending: map[uint64]time.Time{}, started: start}
	tick := 0
	for ; tick < 10; tick++ {
		l.receivePing(uint64(tick+1), uint64(tick), start.Add(time.Duration(tick)*h))
	}
	lost := start.Add(time.Duration(tick-1) * h) // the last pong that arrived
	var failed time.Time
	for ; tick < 40 && failed.IsZero(); tick++ {
		now := start.Add(time.Duration(tick) * h)
		l.receivePing(uint64(tick+1), uint64(10), now) // still confirms pong 10
		if !l.heartbeat(now) || !l.healthyLocked(now) {
			failed = now
		}
	}
	if failed.IsZero() || failed.Sub(lost) > o.Timeout+h {
		t.Fatalf("one-way loss detected %v after the last confirmed pong, want within %v", failed.Sub(lost), o.Timeout+h)
	}
}

// A reply that arrives after the health deadline must not revive the Link:
// selection may already have dropped it, and nothing would select it again.
func TestLateReplyCannotReviveLink(t *testing.T) {
	o := (Options{}).defaults()
	start := time.Unix(1000, 0)
	l := &Link{ctx: context.Background(), options: o, pathAcknowledged: true, control: make(chan []byte, 8), pending: map[uint64]time.Time{}}
	l.heartbeat(start)
	l.recordPong(l.nextPing, start.Add(time.Millisecond))
	l.heartbeat(start.Add(o.Heartbeat))
	late := l.probeSince.Add(o.Timeout)
	l.recordPong(l.nextPing, late)
	if l.healthyLocked(late) || l.heartbeat(late) {
		t.Fatal("a reply after the deadline revived the Link")
	}

	a := (Options{Accepted: true}).defaults()
	acceptor := &Link{ctx: context.Background(), options: a, pathAcknowledged: true, control: make(chan []byte, 8), pending: map[uint64]time.Time{}, started: start, peerPing: start}
	if !acceptor.expiredLocked(start.Add(a.Timeout)) || acceptor.expiredLocked(start.Add(a.Timeout-time.Millisecond)) {
		t.Fatal("accepted deadline is not one timeout after the last ping")
	}
}

// The health loop closes a Link at its deadline instead of the next heartbeat.
func TestLinkClosesAtHealthDeadline(t *testing.T) {
	options := Options{Heartbeat: 300 * time.Millisecond, Timeout: 700 * time.Millisecond}
	a, b := pipePair()
	var mute sync.Mutex
	muted := false
	// Answer pings until muted, like a peer whose path then goes silent.
	go func() {
		for {
			raw, err := b.Receive(context.Background())
			if err != nil {
				return
			}
			mute.Lock()
			silent := muted
			mute.Unlock()
			if raw[0] == wire.MsgPing && !silent {
				reply := append([]byte{}, raw[:9]...)
				reply[0] = wire.MsgPong
				b.Send(context.Background(), reply)
			}
		}
	}()
	l := newTestLink(t, a, options)
	deadline := time.Now().Add(3 * time.Second)
	for !l.Healthy() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !l.Healthy() {
		t.Fatal("link did not become healthy")
	}
	mute.Lock()
	muted = true
	mute.Unlock()
	// Let a reply already in flight land first.
	time.Sleep(50 * time.Millisecond)
	var since time.Time
	for since.IsZero() {
		l.mu.Lock()
		since = l.probeSince
		l.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	select {
	case <-l.Done():
	case <-time.After(3 * time.Second):
		t.Fatal("silent link was not closed")
	}
	// Closing on the following heartbeat would take up to Timeout+Heartbeat.
	if elapsed := time.Since(since); elapsed > options.Timeout+options.Heartbeat/2 {
		t.Fatalf("link closed %v after its first unanswered probe, want about %v", elapsed, options.Timeout)
	}
}

func TestOnlySelectedLinkForwardsWhenHeartbeatsTimeOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	a, b := pipePair()
	var mute atomic.Bool
	received := make(chan []byte, 1)
	go func() {
		for {
			raw, err := b.Receive(ctx)
			if err != nil {
				return
			}
			switch raw[0] {
			case wire.MsgPing:
				if !mute.Load() {
					reply := append([]byte{wire.MsgPong}, raw[1:9]...)
					if b.Send(ctx, reply) != nil {
						return
					}
				}
			case wire.MsgIP:
				received <- raw
			}
		}
	}()
	l := newTestLink(t, a, Options{Heartbeat: 50 * time.Millisecond, Timeout: 250 * time.Millisecond})
	e := newSelector("")
	e.Add(l)
	waitFor := func(condition func() bool, what string) {
		t.Helper()
		timer := time.NewTicker(5 * time.Millisecond)
		defer timer.Stop()
		for !condition() {
			select {
			case <-timer.C:
			case <-ctx.Done():
				t.Fatalf("timed out waiting for %s", what)
			}
		}
	}
	waitFor(func() bool {
		e.Report() // select the healthy Link
		return e.Active() == l && l.Healthy()
	}, "initial link selection")
	mute.Store(true)
	waitFor(l.Held, "heartbeat timeout")
	payload := []byte{0x45, 1, 2}
	frame := testFrame(t, payload)
	if err := e.Send(ctx, frame); err != nil {
		t.Fatalf("send over the only Link after its timeout: %v", err)
	}
	select {
	case got := <-received:
		if want := append([]byte{wire.MsgIP, frame[1]}, payload...); !bytes.Equal(got, want) {
			t.Fatalf("received message %x, want %x", got, want)
		}
	case <-ctx.Done():
		t.Fatal("held Link did not forward the frame")
	}
	mute.Store(false)
	waitFor(l.Healthy, "link recovery")
}

// A dialer and an accepted Link over one channel keep each other healthy for
// many timeouts: each ping confirms the pong for the one before.
func TestAcceptedLinkConfirmedByDialer(t *testing.T) {
	options := Options{Heartbeat: 100 * time.Millisecond, Timeout: 300 * time.Millisecond}
	a, b := pipePair()
	dialer := newTestLink(t, a, options)
	accepted := options
	accepted.Accepted = true
	acceptor := newTestLink(t, b, accepted)
	deadline := time.Now().Add(3 * time.Second)
	for !(dialer.Healthy() && acceptor.Healthy()) && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	for end := time.Now().Add(5 * options.Timeout); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if !dialer.Healthy() || !acceptor.Healthy() {
			acceptor.mu.Lock()
			heard, ping, started, answered := acceptor.peerHeard, acceptor.peerPing, acceptor.started, acceptor.confirmed
			acceptor.mu.Unlock()
			dialer.mu.Lock()
			echo := dialer.lastPongNonce
			dialer.mu.Unlock()
			t.Fatalf("dialer healthy %v, acceptor healthy %v; heard %v ago, ping %v ago, started %v ago, confirmed %d, dialer echo %d", dialer.Healthy(), acceptor.Healthy(), time.Since(heard), time.Since(ping), time.Since(started), answered, echo)
		}
	}
}

// A busy Link's probes wait behind its stream bytes: while those keep
// arriving it stays up without an answer, and once they stop it fails one
// timeout later, on either side.
func TestStreamBytesKeepABusyLinkUp(t *testing.T) {
	o := (Options{}).defaults()
	h := o.Heartbeat
	start := time.Unix(1000, 0)
	for _, accepted := range []bool{false, true} {
		options := o
		options.Accepted = accepted
		l := &Link{ctx: context.Background(), options: options, started: start, pathAcknowledged: true, control: make(chan []byte, 64), pending: map[uint64]time.Time{}}
		if accepted {
			l.receivePing(1, 0, start)
		} else {
			l.heartbeat(start)
			raw := <-l.control
			l.recordPong(binary.BigEndian.Uint64(raw[1:]), start.Add(time.Millisecond))
		}
		ticks := 4 * int(o.Timeout/h)
		now := start
		for tick := 1; tick <= ticks; tick++ {
			now = start.Add(time.Duration(tick) * h)
			l.sawTraffic(now)
			if !l.heartbeat(now) || !l.healthyLocked(now) {
				t.Fatalf("accepted=%v: a Link receiving traffic failed after %v without a probe answer", accepted, now.Sub(start))
			}
		}
		if at := now.Add(o.Timeout - time.Millisecond); !l.healthyLocked(at) {
			t.Fatalf("accepted=%v: failed before a timeout after its last stream bytes", accepted)
		}
		if at := now.Add(o.Timeout); l.heartbeat(at) || l.healthyLocked(at) {
			t.Fatalf("accepted=%v: still up a timeout after its last stream bytes", accepted)
		}
	}
}

// A TCP-backed Link survives one retransmission of a pong: the confirmation
// it waits for arrives a round trip, one of the dialer's heartbeats and a
// retransmission timeout after the last one. It still fails once that passes.
func TestTCPLinkToleratesOneRetransmission(t *testing.T) {
	o := Options{Heartbeat: 167 * time.Millisecond, Timeout: 500 * time.Millisecond, Accepted: true}
	rtt := 140 * time.Millisecond
	start := time.Unix(1000, 0)
	for _, transport := range []model.Transport{model.TCP, model.UDP} {
		l := &Link{ctx: context.Background(), options: o, info: Info{Transport: transport}, pathAcknowledged: true, control: make(chan []byte, 8), pending: map[uint64]time.Time{}, started: start, rtt: rtt}
		l.receivePing(1, 1, start)
		stalled := start.Add(2*rtt + tcpRTOMin + o.Heartbeat - time.Millisecond)
		alive := l.heartbeat(stalled) && l.healthyLocked(stalled)
		if alive != (transport == model.TCP) {
			t.Fatalf("%s: alive %v after a retransmitted pong", transport, alive)
		}
		if transport != model.TCP {
			continue
		}
		l.receivePing(2, 2, stalled)
		if !l.healthyLocked(stalled.Add(time.Millisecond)) {
			t.Fatal("tcp: late confirmation did not keep the link")
		}
		if dead := stalled.Add(l.timeoutLocked()); l.heartbeat(dead) || l.healthyLocked(dead) {
			t.Fatal("tcp: link outlived its timeout without confirmations")
		}
	}
}

// Stats reports when anything last arrived: it follows the peer's answers
// and stops when the peer falls silent.
func TestStatsReportsLastArrival(t *testing.T) {
	options := Options{Heartbeat: 100 * time.Millisecond, Timeout: 2 * time.Second}
	a, b := pipePair()
	var muted atomic.Bool
	go func() {
		for {
			raw, err := b.Receive(context.Background())
			if err != nil {
				return
			}
			if raw[0] == wire.MsgPing && !muted.Load() {
				reply := append([]byte{}, raw[:9]...)
				reply[0] = wire.MsgPong
				b.Send(context.Background(), reply)
			}
		}
	}()
	l := newTestLink(t, a, options)
	deadline := time.Now().Add(3 * time.Second)
	for !l.Healthy() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	first := l.Stats().Received
	if first.IsZero() || time.Since(first) > time.Second {
		t.Fatalf("received = %v after the link came up", first)
	}
	time.Sleep(300 * time.Millisecond)
	if later := l.Stats().Received; !later.After(first) {
		t.Fatalf("received did not advance with answered heartbeats: %v then %v", first, later)
	}
	muted.Store(true)
	time.Sleep(150 * time.Millisecond) // let answers in flight land
	silent := l.Stats().Received
	time.Sleep(400 * time.Millisecond)
	if got := l.Stats().Received; !got.Equal(silent) {
		t.Fatalf("received advanced while the peer was silent: %v then %v", silent, got)
	}
}

type probeDroppingChannel struct {
	*pipeChannel
	dropProbes    *atomic.Bool
	droppedProbes *atomic.Int64
}

func (c *probeDroppingChannel) Send(ctx context.Context, b []byte) error {
	if c.dropProbes.Load() && len(b) > 0 && (b[0] == wire.MsgPing || b[0] == wire.MsgPong) {
		c.droppedProbes.Add(1)
		return nil
	}
	return c.pipeChannel.Send(ctx, b)
}

type testStreamHandler struct {
	mu       sync.Mutex
	out      [][]byte
	received atomic.Int64
}

func (h *testStreamHandler) StreamsReady(*Link) {}
func (h *testStreamHandler) LinkHealthy(*Link)  {}
func (h *testStreamHandler) ReceiveStream(_ *Link, raw []byte, _ *packetbuf.Buffer) bool {
	if len(raw) == 0 {
		return false
	}
	h.received.Add(1)
	return true
}
func (h *testStreamHandler) PullStream(_ *Link, dst [][]byte, _ []*packetbuf.Buffer) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := min(len(dst), len(h.out))
	for i := range n {
		dst[i] = h.out[i]
	}
	h.out = h.out[n:]
	return n
}
func (h *testStreamHandler) enqueue(l *Link, payload []byte) {
	msg := append([]byte{wire.MsgStream}, payload...)
	h.mu.Lock()
	h.out = append(h.out, msg)
	h.mu.Unlock()
	l.WakeStreams()
}

// Across every transport (UDP, TCP, WS, WSS) and every payload message kind
// (MsgIP, MsgData, MsgStream), validated traffic keeps both dialer and
// acceptor healthy even when 100% of heartbeats are dropped, and both ends
// fail cleanly once traffic stops.
func TestPayloadTrafficKeepsLinksHealthyAcrossAllTransports(t *testing.T) {
	type tc struct {
		transport model.Transport
		kind      string
	}
	cases := []tc{
		{model.UDP, "ip"},
		{model.UDP, "data"},
		{model.TCP, "ip"},
		{model.TCP, "data"},
		{model.TCP, "stream"},
		{model.WS, "ip"},
		{model.WS, "data"},
		{model.WS, "stream"},
		{model.WSS, "ip"},
		{model.WSS, "data"},
		{model.WSS, "stream"},
	}

	// Valid synthetic IPv4 header (20 bytes) + 12 bytes payload for MsgIP.
	validIPv4 := make([]byte, 32)
	validIPv4[0] = 0x45
	binary.BigEndian.PutUint16(validIPv4[2:4], uint16(len(validIPv4)))
	validIPv4[8] = 64
	validIPv4[9] = 17
	copy(validIPv4[12:16], []byte{10, 99, 0, 1})
	copy(validIPv4[16:20], []byte{10, 99, 0, 2})

	for _, c := range cases {
		t.Run(string(c.transport)+"/"+c.kind, func(t *testing.T) {
			t.Parallel()
			var dropProbes atomic.Bool
			var droppedProbes atomic.Int64
			rawA, rawB := pipePair()
			chA := &probeDroppingChannel{pipeChannel: rawA, dropProbes: &dropProbes, droppedProbes: &droppedProbes}
			chB := &probeDroppingChannel{pipeChannel: rawB, dropProbes: &dropProbes, droppedProbes: &droppedProbes}

			var streamsA, streamsB *testStreamHandler
			optA := Options{Heartbeat: 60 * time.Millisecond, Timeout: 240 * time.Millisecond}
			optB := Options{Heartbeat: 60 * time.Millisecond, Timeout: 240 * time.Millisecond, Accepted: true}
			if c.kind == "stream" {
				streamsA, streamsB = &testStreamHandler{}, &testStreamHandler{}
				optA.Streams, optB.Streams = streamsA, streamsB
			}

			info := Info{NetworkID: testNetwork, EdgeID: testSource, PeerID: testDest, CandidateID: "candidate", Transport: c.transport}
			dialer, err := New(context.Background(), chA, info, testHeaders{}, optA)
			if err != nil {
				t.Fatal(err)
			}
			defer dialer.Close()
			acceptor, err := New(context.Background(), chB, info, testHeaders{}, optB)
			if err != nil {
				t.Fatal(err)
			}
			defer acceptor.Close()

			// Wait for initial probe-based admission on both ends.
			upDeadline := time.Now().Add(3 * time.Second)
			for !(dialer.Healthy() && acceptor.Healthy()) && time.Now().Before(upDeadline) {
				time.Sleep(5 * time.Millisecond)
			}
			if !dialer.Healthy() || !acceptor.Healthy() {
				t.Fatalf("links failed initial admission: dialer=%v acceptor=%v", dialer.Healthy(), acceptor.Healthy())
			}

			// Drain incoming packet queues in background so readLoop never blocks.
			drainCtx, stopDrain := context.WithCancel(context.Background())
			defer stopDrain()
			var rxDialer, rxAcceptor atomic.Int64
			drain := func(l *Link, counter *atomic.Int64) {
				var buf [8]*packetbuf.Buffer
				for {
					n, err := l.ReadOwnedBatch(drainCtx, buf[:])
					if err != nil {
						return
					}
					counter.Add(int64(n))
					packetbuf.ReleaseAll(buf[:n])
				}
			}
			if c.kind != "stream" {
				go drain(dialer, &rxDialer)
				go drain(acceptor, &rxAcceptor)
			}

			var frame []byte
			switch c.kind {
			case "ip":
				frame = testFrame(t, validIPv4)
			case "data":
				frame, err = wire.AppendOverlay(nil, wire.OverlayHeader{Kind: 1, Network: testNetwork.Wire(), Source: testSource.Wire(), Destination: testDest.Wire(), HopLimit: 9}, []byte("non-ip-payload"))
				if err != nil {
					t.Fatal(err)
				}
			}

			// Drop 100% of heartbeats in both directions while sending real payload traffic.
			dropProbes.Store(true)
			keepUntil := time.Now().Add(4 * optA.Timeout)
			for time.Now().Before(keepUntil) {
				if c.kind == "stream" {
					streamsA.enqueue(dialer, []byte("stream-ab"))
					streamsB.enqueue(acceptor, []byte("stream-ba"))
				} else {
					if err := dialer.Send(context.Background(), frame); err != nil {
						t.Fatalf("dialer send failed while traffic active: %v", err)
					}
					if err := acceptor.Send(context.Background(), frame); err != nil {
						t.Fatalf("acceptor send failed while traffic active: %v", err)
					}
				}
				if !dialer.Healthy() || !acceptor.Healthy() {
					t.Fatalf("link turned unhealthy during active %s traffic on %s: dialer=%v acceptor=%v", c.kind, c.transport, dialer.Healthy(), acceptor.Healthy())
				}
				time.Sleep(25 * time.Millisecond)
			}
			if got := droppedProbes.Load(); got < 4 {
				t.Fatalf("expected >= 4 dropped probes during traffic window, got %d", got)
			}
			if c.kind == "stream" {
				if streamsA.received.Load() == 0 || streamsB.received.Load() == 0 {
					t.Fatalf("expected stream frames on both sides, got A=%d B=%d", streamsA.received.Load(), streamsB.received.Load())
				}
			} else {
				if rxDialer.Load() == 0 || rxAcceptor.Load() == 0 {
					t.Fatalf("expected payload frames on both sides, got dialer=%d acceptor=%d", rxDialer.Load(), rxAcceptor.Load())
				}
			}

			// Stop traffic with heartbeats still dropped: both ends must fail within bounded timeout.
			stopDrain()
			failWait := 5 * optA.Timeout
			if c.transport != model.UDP {
				// TCP-backed links add tcpRTOMin + extra heartbeat headroom.
				failWait += 2 * time.Second
			}
			failDeadline := time.Now().Add(failWait)
			for (dialer.Healthy() || acceptor.Healthy()) && time.Now().Before(failDeadline) {
				time.Sleep(15 * time.Millisecond)
			}
			if dialer.Healthy() || acceptor.Healthy() {
				t.Fatalf("links stayed healthy after traffic stopped without heartbeats: dialer=%v acceptor=%v", dialer.Healthy(), acceptor.Healthy())
			}
		})
	}
}

// Rejected MsgIP frames (headers.Rebuild == false) must not keep a silent Link up.
func TestInvalidIPDoesNotKeepLinkHealthy(t *testing.T) {
	var dropProbes atomic.Bool
	var droppedProbes atomic.Int64
	rawA, rawB := pipePair()
	chA := &probeDroppingChannel{pipeChannel: rawA, dropProbes: &dropProbes, droppedProbes: &droppedProbes}
	chB := &probeDroppingChannel{pipeChannel: rawB, dropProbes: &dropProbes, droppedProbes: &droppedProbes}

	info := Info{NetworkID: testNetwork, EdgeID: testSource, PeerID: testDest, CandidateID: "candidate", Transport: model.UDP}
	dialer, err := New(context.Background(), chA, info, testHeaders{}, Options{Heartbeat: 60 * time.Millisecond, Timeout: 240 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	defer dialer.Close()
	acceptor, err := New(context.Background(), chB, info, testHeaders{}, Options{Heartbeat: 60 * time.Millisecond, Timeout: 240 * time.Millisecond, Accepted: true})
	if err != nil {
		t.Fatal(err)
	}
	defer acceptor.Close()

	upDeadline := time.Now().Add(3 * time.Second)
	for !(dialer.Healthy() && acceptor.Healthy()) && time.Now().Before(upDeadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !dialer.Healthy() || !acceptor.Healthy() {
		t.Fatalf("links failed initial admission: dialer=%v acceptor=%v", dialer.Healthy(), acceptor.Healthy())
	}

	dropProbes.Store(true)
	invalidIP := wire.AppendIP(nil, 9, []byte{0xff, 0x00, 0x01, 0x02})
	failDeadline := time.Now().Add(4 * 240 * time.Millisecond)
	for acceptor.Healthy() && time.Now().Before(failDeadline) {
		_ = rawA.Send(context.Background(), invalidIP)
		time.Sleep(25 * time.Millisecond)
	}
	if acceptor.Healthy() {
		t.Fatal("invalid MsgIP frames kept acceptor link healthy without heartbeats")
	}
	if acceptor.Stats().Dropped == 0 {
		t.Fatal("expected rejected MsgIP frames to be counted as dropped")
	}
}

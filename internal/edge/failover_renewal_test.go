package edge_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/edge"
	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// dropProxy forwards TCP connections to target. Once drop is set, it
// discards what arrives in both directions and keeps the connections open,
// as a path that went silent.
type dropProxy struct {
	ln     net.Listener
	target string
	drop   atomic.Bool
}

func newDropProxy(t *testing.T, target string) *dropProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &dropProxy{ln: ln, target: target}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp4", target)
			if err != nil {
				in.Close()
				continue
			}
			t.Cleanup(func() { in.Close(); out.Close() })
			go p.pump(out, in)
			go p.pump(in, out)
		}
	}()
	return p
}

func (p *dropProxy) pump(dst, src net.Conn) {
	buf := make([]byte, 64<<10)
	for {
		n, err := src.Read(buf)
		if err != nil {
			dst.Close()
			return
		}
		if p.drop.Load() {
			continue
		}
		if _, err := dst.Write(buf[:n]); err != nil {
			src.Close()
			return
		}
	}
}

// selectedLink is the Link a Manager reports selected and healthy.
func selectedLink(m *edge.Manager) (model.LinkStatus, bool) {
	for _, l := range m.Report() {
		if l.State == model.LinkSelected && l.Healthy {
			return l, true
		}
	}
	return model.LinkStatus{}, false
}

// When the Network's failover time shrinks, the Link a dialer set up under
// the longer one is renewed: the acceptor, which times the Link by the
// heartbeat the dialer's HELLO stated, then fails it within the new
// failover time when the path goes silent, and a stream on the Edge keeps
// its bytes across the renewal.
func TestAcceptorTimeoutFollowsAShorterFailoverTime(t *testing.T) {
	a, b, snapshots := managerPair(t, 90, edge.Options{}, edge.Options{})
	accepted := make(chan hop.Hop, 1)
	done := make(chan struct{})
	defer close(done)
	// The Manager closes a stream when its handler returns.
	a.EnableStreams(func(_ context.Context, _, _ model.ID, h hop.Hop) {
		accepted <- h
		<-done
	})
	b.EnableStreams(func(context.Context, model.ID, model.ID, hop.Hop) {})
	proxy := newDropProxy(t, fmt.Sprintf("127.0.0.1:%d", a.Port()))
	apply := func(revision uint64, failover uint32) {
		t.Helper()
		snapA, snapB := snapshots(revision, model.TCP, func(n *model.NetworkConfig) {
			n.FailoverTime = failover
			n.Peers[0].Endpoints[0].URL = "tcp://" + proxy.ln.Addr().String()
		}, false)
		snapA.Networks[0].FailoverTime = failover
		if err := a.Apply(snapA); err != nil {
			t.Fatal(err)
		}
		if err := b.Apply(snapB); err != nil {
			t.Fatal(err)
		}
	}

	apply(1, 12000)
	var before model.LinkStatus
	waitUntil(t, "no selected Link on the acceptor", func() bool {
		var ok bool
		before, ok = selectedLink(a)
		_, dialed := selectedLink(b)
		return ok && before.Accepted && dialed
	})
	stream, err := b.OpenStream(context.Background(), testutil.ID(1), testutil.ID(10))
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	part1, part2 := bytes.Repeat([]byte("1"), 256<<10), bytes.Repeat([]byte("2"), 256<<10)
	write := func(p []byte) chan error {
		done := make(chan error, 1)
		go func() { _, err := stream.Write(p); done <- err }()
		return done
	}
	wrote := write(part1)
	var server hop.Hop
	select {
	case server = <-accepted:
	case <-time.After(10 * time.Second):
		t.Fatal("the acceptor got no stream")
	}
	defer server.Close()
	got := make([]byte, len(part1)+len(part2))
	if _, err := io.ReadFull(server, got[:len(part1)]); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}

	apply(2, 2000)
	waitUntil(t, "the Link set up under 12 s was not renewed", func() bool {
		now, ok := selectedLink(a)
		if !ok || now.LinkID == before.LinkID {
			return false
		}
		for _, l := range a.Report() {
			if l.LinkID == before.LinkID {
				return false
			}
		}
		return true
	})
	wrote = write(part2)
	if _, err := io.ReadFull(server, got[len(part1):]); err != nil {
		t.Fatal(err)
	}
	if err := <-wrote; err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, append(part1, part2...)) {
		t.Fatal("the stream's bytes changed across the renewal")
	}

	proxy.drop.Store(true)
	silent := time.Now()
	waitUntil(t, "the acceptor never failed the silent Link", func() bool {
		_, ok := selectedLink(a)
		return !ok
	})
	took := time.Since(silent)
	t.Logf("the acceptor failed the silent Link after %v", took)
	// At 2 s, an acceptor fails a Link its timeout, 1 s, and one dialer
	// heartbeat, 1/3 s, after the last ping; timed by the 12 s Link's HELLO
	// it would take 8 s. The limit leaves room for a loaded host.
	if limit := 3 * time.Second; took > limit {
		t.Fatalf("the acceptor failed the silent Link after %v, want within %v", took, limit)
	}
}

// A peer that settles duplicates and does not renew a Link, as one older
// than renewal on a new failover time, retires the replacement: the end that
// renewed stops redialing instead of dialing replacements it retires again.
func TestRenewalStopsWhenThePeerKeepsTheLink(t *testing.T) {
	a, b, snapshots := managerPair(t, 94, edge.Options{}, edge.Options{})
	snapA, snapB := snapshots(1, model.TCP, nil, false)
	if err := a.Apply(snapA); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(snapB); err != nil {
		t.Fatal(err)
	}
	var kept model.LinkStatus
	waitUntil(t, "no selected Link", func() bool {
		var ok bool
		kept, ok = selectedLink(a)
		_, dialed := selectedLink(b)
		return ok && dialed
	})
	// A, the lower Node ID, settles duplicates; only B renews.
	b.RenewLinksForTest()
	seen := map[string]bool{}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, l := range b.Report() {
			if l.LinkID != kept.LinkID && !strings.HasPrefix(l.LinkID, "attempt:") {
				seen[l.LinkID] = true
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if now, ok := selectedLink(a); !ok || now.LinkID != kept.LinkID {
		t.Fatalf("A no longer keeps its Link %s", kept.LinkID[:8])
	}
	if len(seen) > 1 {
		t.Fatalf("B dialed %d replacements A retired, want at most one", len(seen))
	}
}

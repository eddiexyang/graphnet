package carrier

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

type framingSink struct{ net.Conn }

func (framingSink) Write(b []byte) (int, error)      { return len(b), nil }
func (framingSink) SetWriteDeadline(time.Time) error { return nil }
func (framingSink) SetReadDeadline(time.Time) error  { return nil }
func (framingSink) Read([]byte) (int, error)         { select {} }
func (framingSink) Close() error                     { return nil }

type gatherFramingSink struct{ framingSink }

func (gatherFramingSink) WriteBuffers(parts net.Buffers) (int64, error) {
	var size int64
	for _, part := range parts {
		size += int64(len(part))
	}
	return size, nil
}

func frame(index uint32, body []byte) []byte {
	out := make([]byte, wire.StreamHeaderSize, wire.StreamHeaderSize+len(body))
	wire.PutStreamHeader(out, index, len(body))
	return append(out, body...)
}

// Measure framing CPU and copies only, without crypto or network I/O.
func BenchmarkStreamFraming(b *testing.B) {
	var framed []byte
	parts := make([][]byte, 0, 64)
	for i := range 32 {
		body := bytes.Repeat([]byte{byte(i)}, 1280)
		f := frame(1, body)
		framed = append(framed, f...)
		parts = append(parts, f[:wire.StreamHeaderSize], f[wire.StreamHeaderSize:])
	}
	for _, mode := range []string{"contiguous", "gather"} {
		b.Run(mode, func(b *testing.B) {
			var conn net.Conn = framingSink{}
			if mode == "gather" {
				conn = gatherFramingSink{}
			}
			l, err := NewStream(conn, false).Open(1)
			if err != nil {
				b.Fatal(err)
			}
			ctx := context.Background()
			b.ReportAllocs()
			b.SetBytes(32 * 1280)
			for b.Loop() {
				if mode == "gather" {
					err = l.SendParts(ctx, parts)
				} else {
					err = l.SendFrames(ctx, framed)
				}
				if err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	a, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	b := <-accepted
	t.Cleanup(func() { a.Close(); b.Close() })
	return a, b
}

func receiveBodies(t *testing.T, l *StreamLink, want int) [][]byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var bodies [][]byte
	for len(bodies) < want {
		frames, err := l.ReceiveOwnedBatch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range frames {
			bodies = append(bodies, bytes.Clone(f.Data[wire.StreamHeaderSize:]))
		}
		packetbuf.ReleaseAll(frames)
	}
	return bodies
}

func TestDirectStreamCarriesOneLink(t *testing.T) {
	x, y := tcpPair(t)
	a, b := NewStream(x, false), NewStream(y, false)
	la, err := a.Open(5)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Open(6); err == nil {
		t.Fatal("a direct stream opened a second Link")
	}
	ctx := context.Background()
	var batch []byte
	for i := range 3 {
		batch = append(batch, frame(5, []byte{byte(i), 1, 2})...)
	}
	if err := la.SendFrames(ctx, batch); err != nil {
		t.Fatal(err)
	}
	lb, err := b.Accept(ctx)
	if err != nil || lb.Index() != 5 {
		t.Fatal("accept", err)
	}
	for i, body := range receiveBodies(t, lb, 3) {
		if !bytes.Equal(body, []byte{byte(i), 1, 2}) {
			t.Fatalf("frame %d: %x", i, body)
		}
	}
	// A frame for another index ends a direct connection.
	if err := la.Send(ctx, frame(9, []byte{1})); err != nil {
		t.Fatal(err)
	}
	if _, err := lb.ReceiveOwnedBatch(ctx); err == nil {
		t.Fatal("a direct stream delivered another Link's frame")
	}
}

// Links on a shared connection are independent: one whose reader stalls
// does not hold back another.
func TestSharedStreamDispatchesLinks(t *testing.T) {
	x, y := tcpPair(t)
	a, b := NewStream(x, true), NewStream(y, true)
	ctx := context.Background()
	var links []*StreamLink
	for _, index := range []uint32{1, 2, 3} {
		l, err := a.Open(index)
		if err != nil {
			t.Fatal(err)
		}
		links = append(links, l)
	}
	for i, l := range links {
		for j := range 10 {
			if err := l.Send(ctx, frame(l.Index(), []byte{byte(i), byte(j)})); err != nil {
				t.Fatal(err)
			}
		}
	}
	accepted := map[uint32]*StreamLink{}
	for range links {
		l, err := b.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		accepted[l.Index()] = l
	}
	// Link 1 is never read; links 2 and 3 still deliver every frame in order.
	for _, index := range []uint32{2, 3} {
		for j, body := range receiveBodies(t, accepted[index], 10) {
			if !bytes.Equal(body, []byte{byte(index - 1), byte(j)}) {
				t.Fatalf("link %d frame %d: %x", index, j, body)
			}
		}
	}
	if b.Links() != 3 {
		t.Fatalf("%d Links", b.Links())
	}
}

// A peer that sends past its credit loses that Link, not the connection.
func TestSharedStreamClosesLinkPastCredit(t *testing.T) {
	x, y := tcpPair(t)
	a, b := NewStream(x, true), NewStream(y, true)
	ctx := context.Background()
	flood, _ := a.Open(1)
	other, _ := a.Open(2)
	body := make([]byte, 8<<10)
	for range sharedQueueBytes/len(body) + 2 {
		if err := flood.Send(ctx, frame(1, body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := other.Send(ctx, frame(2, []byte("ok"))); err != nil {
		t.Fatal(err)
	}
	var floodRx, otherRx *StreamLink
	for floodRx == nil || otherRx == nil {
		l, err := b.Accept(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if l.Index() == 1 {
			floodRx = l
		} else {
			otherRx = l
		}
	}
	if got := receiveBodies(t, otherRx, 1); string(got[0]) != "ok" {
		t.Fatalf("other Link got %q", got[0])
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	for {
		frames, err := floodRx.ReceiveOwnedBatch(readCtx)
		packetbuf.ReleaseAll(frames)
		if err != nil {
			if !errors.Is(err, ErrCreditOverrun) {
				t.Fatal("the flooding Link did not end for its credit:", err)
			}
			break
		}
	}
	select {
	case <-b.Done():
		t.Fatal("the connection closed with the Link")
	default:
	}
}

func TestStreamRejectsMalformedHeaders(t *testing.T) {
	for name, header := range map[string][]byte{
		"zero index":  {0, 0, 0, 0, 0, 1},
		"zero length": {0, 0, 0, 1, 0, 0},
		"too long":    {0, 0, 0, 1, 0xff, 0xff},
	} {
		t.Run(name, func(t *testing.T) {
			x, y := tcpPair(t)
			b := NewStream(y, false)
			x.Write(append(header, 1))
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()
			if _, err := b.Accept(ctx); err == nil {
				t.Fatal("accepted a malformed frame")
			}
		})
	}
}

func TestDirectStreamHalfClosePreservesReverseDirection(t *testing.T) {
	x, y := tcpPair(t)
	a, b := NewStream(x, false), NewStream(y, false)
	la, err := a.Open(7)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := la.Send(ctx, frame(7, []byte("req"))); err != nil {
		t.Fatal(err)
	}
	if err := x.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("la.CloseWrite: %v", err)
	}
	lb, err := b.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := receiveBodies(t, lb, 1); string(got[0]) != "req" {
		t.Fatalf("got %q, want req", got[0])
	}
	// Clean frame-boundary EOF must NOT close lb's write half.
	if _, err := lb.ReceiveOwnedBatch(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF, got %v", err)
	}
	if err := lb.Send(ctx, frame(7, []byte("reply-after-eof"))); err != nil {
		t.Fatalf("lb.Send failed after clean EOF: %v", err)
	}
	if err := y.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("lb.CloseWrite: %v", err)
	}
	if got := receiveBodies(t, la, 1); string(got[0]) != "reply-after-eof" {
		t.Fatalf("la got %q, want reply-after-eof", got[0])
	}
	if _, err := la.ReceiveOwnedBatch(ctx); !errors.Is(err, io.EOF) {
		t.Fatalf("la expected io.EOF, got %v", err)
	}
}

func TestCompactTransitionAndExtendedFrames(t *testing.T) {
	a, b := net.Pipe()
	s, r := NewStream(a, true), NewStream(b, true)
	defer s.Close()
	defer r.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	from, _ := s.Open(1)
	to, _ := r.Open(1)
	if from.ReserveCompact() != 1 || !from.EnableCompact(1) || !to.EnableCompact(1) {
		t.Fatal("alias")
	}
	short := make([]byte, 3+17)
	wire.PutShortTCP(short, 1, 17)
	go func() {
		for range 3 {
			if err := from.SendCompact(ctx, short); err != nil {
				return
			}
			if err := from.Send(ctx, frame(2, []byte("handshake"))); err != nil {
				return
			}
		}
	}()
	extra, err := r.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range []*StreamLink{to, extra} {
		for count := 0; count < 3; {
			batch, err := l.ReceiveOwnedBatch(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range batch {
				if l == to && len(b.Data) != 6+17 || l == extra && !bytes.Equal(b.Data, frame(2, []byte("handshake"))) {
					t.Fatalf("%x", b.Data)
				}
				b.Release()
				count++
			}
		}
	}
}

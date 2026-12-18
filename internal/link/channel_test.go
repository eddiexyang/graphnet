package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func identity(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	s[0] = seed
	return ed25519.NewKeyFromSeed(s)
}

var (
	dialerKey   = identity(1)
	acceptorKey = identity(2)
	dialerPub   = dialerKey.Public().(ed25519.PublicKey)
	acceptorPub = acceptorKey.Public().(ed25519.PublicKey)
)

func allow(kex noise.KEX) Authorize {
	return func(in noise.Initiation) (ed25519.PublicKey, error) {
		x, _ := noise.Ed25519PublicToX25519(dialerPub)
		if in.Peer != x || in.KEX != kex {
			return nil, errors.New("not allowed")
		}
		return dialerPub, nil
	}
}

// recorder keeps every byte a connection writes.
type recorder struct {
	net.Conn
	mu  sync.Mutex
	out bytes.Buffer
}

func (r *recorder) Write(p []byte) (int, error) {
	r.mu.Lock()
	r.out.Write(p)
	r.mu.Unlock()
	return r.Conn.Write(p)
}

func (r *recorder) bytes() []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return bytes.Clone(r.out.Bytes())
}

func tcpConns(t testing.TB) (net.Conn, net.Conn) {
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

type pair struct {
	dialer, acceptor *NoiseChannel
	wire             func() []byte
}

// channels returns a dialer and acceptor after their handshake on carrier.
func channels(t testing.TB, kind noise.Carrier, suite noise.Suite, kex noise.KEX) pair {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var dialConn carrier.Conn
	acceptConn := make(chan carrier.Conn, 1)
	var recorded func() []byte
	switch kind {
	case noise.UDP:
		hubA, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		hubB, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { hubA.Close(); hubB.Close() })
		if dialConn, err = hubA.Dial(netip.MustParseAddrPort(hubB.LocalAddr().String())); err != nil {
			t.Fatal(err)
		}
		go func() {
			d, _ := hubB.Accept(context.Background())
			acceptConn <- d
		}()
		recorded = func() []byte { return nil }
	case noise.TCP:
		x, y := tcpConns(t)
		rec := &recorder{Conn: x}
		recorded = rec.bytes
		var err error
		if dialConn, err = carrier.NewStream(rec, false).Open(StreamIndex(dialerPub, acceptorPub)); err != nil {
			t.Fatal(err)
		}
		go func() {
			l, _ := carrier.NewStream(y, false).Accept(context.Background())
			acceptConn <- l
		}()
	case noise.WS:
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, brw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				return
			}
			fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", carrier.WebSocketAcceptKey(r.Header.Get("Sec-WebSocket-Key")))
			brw.Flush()
			ws, err := carrier.AcceptWebSocket(ctx, conn, brw.Reader, conn, conn.LocalAddr(), conn.RemoteAddr(), r.URL.Path)
			if err != nil {
				conn.Close()
				acceptConn <- nil
				return
			}
			acceptConn <- ws
		}))
		t.Cleanup(server.Close)
		u, _ := url.Parse(strings.Replace(server.URL, "http://", "ws://", 1) + "/gn")
		var err error
		if dialConn, err = carrier.DialWebSocketAt(ctx, u, 4, netip.Addr{}, StreamIndex(dialerPub, acceptorPub)); err != nil {
			t.Fatal(err)
		}
		recorded = func() []byte { return nil }
	}
	accepted := make(chan *NoiseChannel, 1)
	go func() {
		c := <-acceptConn
		if c == nil {
			accepted <- nil
			return
		}
		ch, err := AcceptChannel(ctx, c, kind, acceptorKey, &noise.ReplayFilter{}, allow(kex))
		if err != nil {
			t.Error("accept:", err)
		}
		accepted <- ch
	}()
	d, err := DialChannel(ctx, dialConn, DialConfig{Identity: dialerKey, Peer: acceptorPub, Suite: suite, KEX: kex, Carrier: kind})
	if err != nil {
		t.Fatal(err)
	}
	a := <-accepted
	if a == nil {
		t.FailNow()
	}
	t.Cleanup(func() { d.Close(); a.Close() })
	return pair{dialer: d, acceptor: a, wire: recorded}
}

func roundTrip(t *testing.T, from, to *NoiseChannel, messages [][]byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := from.SendBatch(ctx, messages); err != nil {
		t.Fatal(err)
	}
	var got [][]byte
	for len(got) < len(messages) {
		buffers, err := to.ReceiveOwnedBatch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range buffers {
			got = append(got, bytes.Clone(b.Data))
		}
		packetbuf.ReleaseAll(buffers)
	}
	for i := range messages {
		if !bytes.Equal(got[i], messages[i]) {
			t.Fatalf("message %d changed", i)
		}
	}
}

func TestChannelsEveryCarrierSuiteAndKEX(t *testing.T) {
	for _, kind := range []noise.Carrier{noise.UDP, noise.TCP, noise.WS} {
		for _, suite := range []noise.Suite{noise.ChaChaPoly, noise.AESGCM, noise.AES128GCM} {
			for kex := noise.X25519; kex <= noise.MLKEM1024; kex++ {
				p := channels(t, kind, suite, kex)
				if p.dialer.ID() != p.acceptor.ID() || !bytes.Equal(p.acceptor.Peer(), dialerPub) {
					t.Fatal("channels disagree")
				}
				batch := [][]byte{{wire.MsgPing, 1}, bytes.Repeat([]byte{wire.MsgIP}, wire.MaxPlaintext)}
				roundTrip(t, p.dialer, p.acceptor, batch)
				roundTrip(t, p.acceptor, p.dialer, batch)
			}
		}
	}
}

// What the dialer writes shows neither identity nor a plaintext message.
func TestStreamWireHidesKeysAndMessages(t *testing.T) {
	p := channels(t, noise.TCP, noise.AES128GCM, noise.X25519)
	secret := bytes.Repeat([]byte("plaintext"), 10)
	roundTrip(t, p.dialer, p.acceptor, [][]byte{secret})
	written := p.wire()
	dx, _ := noise.Ed25519PublicToX25519(dialerPub)
	ax, _ := noise.Ed25519PublicToX25519(acceptorPub)
	for _, leak := range [][]byte{dialerPub, acceptorPub, dx[:], ax[:], secret[:16]} {
		if bytes.Contains(written, leak) {
			t.Fatal("the wire shows a key or plaintext")
		}
	}
}

// An acceptor refuses a Link index whose high bit does not follow the
// keys' order.
func TestStreamIndexRule(t *testing.T) {
	x, y := tcpConns(t)
	lower := bytes.Compare(dialerPub, acceptorPub) < 0
	bad := uint32(1)
	if !lower {
		bad |= wire.IndexHighBit
	}
	l, err := carrier.NewStream(x, false).Open(bad)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go DialChannel(ctx, l, DialConfig{Identity: dialerKey, Peer: acceptorPub, Suite: noise.ChaChaPoly, KEX: noise.X25519, Carrier: noise.TCP})
	accepted, err := carrier.NewStream(y, false).Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptChannel(ctx, accepted, noise.TCP, acceptorKey, nil, allow(noise.X25519)); err == nil {
		t.Fatal("accepted a Link index against the key order")
	}
}

// A repeated UDP Init, as when the Resp was lost, gets the same Resp again.
func TestRepeatedInitGetsResp(t *testing.T) {
	p := channels(t, noise.UDP, noise.ChaChaPoly, noise.X25519)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	plain, err := p.acceptor.open(ctx, append([]byte{wire.UDPInit}, make([]byte, 40)...))
	if plain != nil || err != nil {
		t.Fatal("a repeated Init was delivered", err)
	}
	frames, err := p.dialer.conn.ReceiveOwnedBatch(ctx)
	if err != nil || frames[0].Data[0] != wire.UDPResp || !bytes.Equal(frames[0].Data, p.acceptor.resend) {
		t.Fatal("no Resp sent again", err)
	}
	packetbuf.ReleaseAll(frames)
}

// Two Links share a hole-punched connection: one whose reader stalls keeps
// at most its credit in flight, and the other carries on.
// sharedLinks opens count Links on one hole-punched connection.
func sharedLinks(t *testing.T, ctx context.Context, count int) (dialers, acceptors []*NoiseChannel, raw []*carrier.StreamLink) {
	t.Helper()
	x, y := tcpConns(t)
	dialSide, acceptSide := carrier.NewStream(x, true), carrier.NewStream(y, true)
	for range count {
		l, err := dialSide.Open(StreamIndex(dialerPub, acceptorPub))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan *NoiseChannel, 1)
		go func() {
			c, _ := acceptSide.Accept(ctx)
			ch, err := AcceptChannel(ctx, c, noise.TCP, acceptorKey, nil, allow(noise.X25519))
			if err != nil {
				t.Error(err)
			}
			done <- ch
		}()
		d, err := DialChannel(ctx, l, DialConfig{Identity: dialerKey, Peer: acceptorPub, Suite: noise.AES128GCM, KEX: noise.X25519, Carrier: noise.TCP})
		if err != nil {
			t.Fatal(err)
		}
		a := <-done
		if a == nil || d.credit == nil || a.credit == nil {
			t.Fatal("no credit on a shared connection")
		}
		dialers, acceptors, raw = append(dialers, d), append(acceptors, a), append(raw, l)
	}
	return dialers, acceptors, raw
}

func TestSharedConnectionCredit(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dialers, acceptors, _ := sharedLinks(t, ctx, 2)
	// The dialers read, as a Link always does, and so take in CREDIT.
	for _, d := range dialers {
		go func() {
			for {
				buffers, err := d.ReceiveOwnedBatch(ctx)
				if err != nil {
					return
				}
				packetbuf.ReleaseAll(buffers)
			}
		}()
	}
	// Link 0's receiver never reads: its sender stops at the window.
	big := bytes.Repeat([]byte{wire.MsgIP}, 8<<10)
	stalled := make(chan error, 1)
	go func() {
		for range 64 {
			if err := dialers[0].Send(ctx, big); err != nil {
				stalled <- err
				return
			}
		}
		stalled <- nil
	}()
	roundTrip(t, dialers[1], acceptors[1], [][]byte{[]byte{wire.MsgPing, 1}})
	for range 64 {
		roundTrip(t, dialers[1], acceptors[1], [][]byte{big})
	}
	select {
	case err := <-stalled:
		t.Fatal("a stalled Link sent past its credit", err)
	case <-time.After(200 * time.Millisecond):
	}
	// Once its receiver reads, the stalled Link finishes.
	go func() {
		for {
			buffers, err := acceptors[0].ReceiveOwnedBatch(ctx)
			if err != nil {
				return
			}
			packetbuf.ReleaseAll(buffers)
		}
	}()
	if err := <-stalled; err != nil {
		t.Fatal(err)
	}
}

// streamFrame is body framed for index, unsealed.
func streamFrame(index uint32, body []byte) []byte {
	frame := make([]byte, wire.StreamHeaderSize+len(body))
	wire.PutStreamHeader(frame, index, len(body))
	copy(frame[wire.StreamHeaderSize:], body)
	return frame
}

// receiveClose reads c until the peer's CLOSE and returns its reason.
func receiveClose(t *testing.T, ctx context.Context, c *NoiseChannel) byte {
	t.Helper()
	for {
		buffers, err := c.ReceiveOwnedBatch(ctx)
		packetbuf.ReleaseAll(buffers)
		var closed PeerClosedError
		if errors.As(err, &closed) {
			return closed.Reason
		}
		if err != nil {
			t.Fatal("no CLOSE:", err)
		}
	}
}

// CLOSE states why a Link on a shared connection ended, and the other Link
// carries on.
func TestSharedConnectionCloseReasons(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dialers, acceptors, raw := sharedLinks(t, ctx, 5)

	dialers[0].Close()
	if r := receiveClose(t, ctx, acceptors[0]); r != wire.CloseNormal {
		t.Errorf("close: reason %d", r)
	}

	dialers[1].closeFor(wire.CloseRetired)
	dialers[1].Close()
	if r := receiveClose(t, ctx, acceptors[1]); r != wire.CloseRetired {
		t.Errorf("retirement: reason %d", r)
	}

	// A frame that does not open is a protocol error for its Link alone.
	if err := raw[2].Send(ctx, streamFrame(raw[2].Index(), make([]byte, 40))); err != nil {
		t.Fatal(err)
	}
	if _, err := acceptors[2].ReceiveOwnedBatch(ctx); err == nil {
		t.Fatal("a forged frame opened")
	}
	acceptors[2].Close()
	if r := receiveClose(t, ctx, dialers[2]); r != wire.CloseProtocol {
		t.Errorf("protocol error: reason %d", r)
	}

	// Frames past the credit end their Link, though each opens: they are
	// sealed as dialer 3 seals them and sent past its credit while its
	// acceptor reads nothing, so grants no more. Link 4's message after them
	// arrives once the frames before it were taken in, the overrun seen. The
	// acceptor may still read those that came before the overrun, then fails.
	body := make([]byte, 8<<10)
	body[0] = wire.MsgData
	for range (256<<10)/len(body) + 4 {
		frame := make([]byte, wire.StreamHeaderSize, wire.StreamHeaderSize+len(body)+noise.TagSize)
		wire.PutStreamHeader(frame, dialers[3].remoteIndex, len(body)+noise.TagSize)
		frame = dialers[3].streamSeal.Seal(frame, frame[:wire.StreamHeaderSize], body)
		if err := raw[3].Send(ctx, frame); err != nil {
			t.Fatal(err)
		}
	}
	roundTrip(t, dialers[4], acceptors[4], [][]byte{{wire.MsgPing, 4}})
	for {
		buffers, err := acceptors[3].ReceiveOwnedBatch(ctx)
		packetbuf.ReleaseAll(buffers)
		if err != nil {
			if !errors.Is(err, carrier.ErrCreditOverrun) {
				t.Fatal("overrun:", err)
			}
			break
		}
	}
	acceptors[3].Close()
	if r := receiveClose(t, ctx, dialers[3]); r != wire.CloseCredit {
		t.Errorf("overrun: reason %d", r)
	}
}

func TestReceiveOwnedBatchDeliversDataBeforeMsgClose(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialers, acceptors, _ := sharedLinks(t, ctx, 1)

	// Queue a data frame immediately followed by CLOSE before acceptor reads,
	// so both arrive in the same ReceiveOwnedBatch call.
	payload := []byte{wire.MsgData, 'o', 'k'}
	if err := dialers[0].Send(ctx, payload); err != nil {
		t.Fatal(err)
	}
	if err := dialers[0].Close(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond)

	var gotData bool
	var gotClose PeerClosedError
	for {
		buffers, err := acceptors[0].ReceiveOwnedBatch(ctx)
		for _, b := range buffers {
			if bytes.Equal(b.Data, payload) {
				gotData = true
			}
		}
		packetbuf.ReleaseAll(buffers)
		if err != nil {
			if !errors.As(err, &gotClose) {
				t.Fatalf("expected PeerClosedError, got %v", err)
			}
			break
		}
	}
	if !gotData {
		t.Fatal("data frame preceding MsgClose in the same batch was dropped")
	}
	if gotClose.Reason != wire.CloseNormal {
		t.Fatalf("close reason = %d, want CloseNormal", gotClose.Reason)
	}
	if r := acceptors[0].closeReason.Load(); r != 0 {
		t.Fatalf("normal peer close unexpectedly marked local closeReason=%d", r-1)
	}
}

// datagramFrom seals message as c would and sends it from conn.
func datagramFrom(t *testing.T, c *NoiseChannel, n uint64, conn *net.UDPConn, to net.Addr, message []byte) {
	t.Helper()
	header := make([]byte, wire.CompactUDPHeader)
	wire.PutShortUDP(header, c.short, n)
	if _, err := conn.WriteTo(c.dgramSeal.Seal(header, n, header, message), to); err != nil {
		t.Fatal(err)
	}
}

// A UDP Link follows its peer to a new address only for an authenticated
// message with the highest counter yet.
func TestUDPRoaming(t *testing.T) {
	p := channels(t, noise.UDP, noise.AES128GCM, noise.X25519)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	listener := p.dialer.RemoteAddr()
	original := p.acceptor.RemoteAddr().String()
	socket := func() *net.UDPConn {
		c, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	receive := func() {
		t.Helper()
		buffers, err := p.acceptor.ReceiveOwnedBatch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		packetbuf.ReleaseAll(buffers)
	}
	message := []byte{wire.MsgPing, 1}
	older := p.dialer.dgramSeal.Next()
	newer := p.dialer.dgramSeal.Next()

	// A forged message from a new address does not move the Link.
	forger := socket()
	header := make([]byte, wire.CompactUDPHeader)
	wire.PutShortUDP(header, p.dialer.short, newer+1)
	forger.WriteTo(append(header, make([]byte, 32)...), listener)

	moved := socket()
	datagramFrom(t, p.dialer, newer, moved, listener, message)
	receive()
	if got := p.acceptor.RemoteAddr().String(); got != moved.LocalAddr().String() {
		t.Fatalf("reply address %s, want %s (was %s)", got, moved.LocalAddr(), original)
	}
	// An authenticated but older message from elsewhere opens and does not
	// move the Link.
	late := socket()
	datagramFrom(t, p.dialer, older, late, listener, message)
	receive()
	if got := p.acceptor.RemoteAddr().String(); got != moved.LocalAddr().String() {
		t.Fatalf("an older counter moved the Link to %s", got)
	}
}

// A Link message is at most wire.MaxPlaintext bytes: on TCP the largest frame
// states 9099 body bytes.
func TestMessageSizeLimit(t *testing.T) {
	for _, kind := range []noise.Carrier{noise.UDP, noise.TCP, noise.WS} {
		p := channels(t, kind, noise.AES128GCM, noise.X25519)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		largest := bytes.Repeat([]byte{wire.MsgStream}, wire.MaxPlaintext)
		roundTrip(t, p.dialer, p.acceptor, [][]byte{largest})
		if err := p.dialer.Send(ctx, append(largest, 0)); err == nil {
			t.Errorf("%d: sent a %d-byte message", kind, wire.MaxPlaintext+1)
		}
		cancel()
		if kind != noise.TCP {
			continue
		}
		recorded := p.wire()
		_, n, err := wire.ParseStreamHeader(recorded)
		if err != nil {
			t.Fatal(err)
		}
		rest := recorded[wire.StreamHeaderSize+n:]
		if len(rest) != 4+3+9099 || !bytes.Equal(rest[:4], make([]byte, 4)) {
			t.Fatalf("missing switch or wrong length %d", len(rest))
		}
		i, size, err := wire.ParseShortTCP(rest[4:])
		if err != nil || i != p.dialer.short || size != 9099 {
			t.Fatalf("short frame %d/%d: %v", i, size, err)
		}
	}
}

// Thirty-two Links share one hole-punched connection in both directions,
// with full-size messages, half of them read slowly; each Link's messages
// all arrive, in order, before the deadline.
func TestSharedConnectionManyLinks(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	const links, messages = 32, 64
	dialers, acceptors, _ := sharedLinks(t, ctx, links)
	var wg sync.WaitGroup
	errs := make(chan error, 4*links)
	send := func(c *NoiseChannel, link int) {
		defer wg.Done()
		for i := range messages {
			size := 1 + (i*977+link*131)%wire.MaxPlaintext
			if i%8 == 0 {
				size = wire.MaxPlaintext
			}
			message := bytes.Repeat([]byte{byte(i)}, size)
			message[0] = wire.MsgIP
			if err := c.Send(ctx, message); err != nil {
				errs <- err
				return
			}
		}
	}
	// A side takes in CREDIT only while it reads, so each keeps reading, as
	// a Link's read loop does, after its messages arrived.
	receive := func(c *NoiseChannel, link int, slow bool) {
		defer func() {
			go func() {
				for {
					buffers, err := c.ReceiveOwnedBatch(ctx)
					if err != nil {
						return
					}
					packetbuf.ReleaseAll(buffers)
				}
			}()
		}()
		defer wg.Done()
		for i := 0; i < messages; {
			buffers, err := c.ReceiveOwnedBatch(ctx)
			if err != nil {
				errs <- err
				return
			}
			for _, b := range buffers {
				size := 1 + (i*977+link*131)%wire.MaxPlaintext
				if i%8 == 0 {
					size = wire.MaxPlaintext
				}
				if len(b.Data) != size || len(b.Data) > 1 && b.Data[1] != byte(i) {
					errs <- errors.New("message out of order or changed")
				}
				i++
			}
			packetbuf.ReleaseAll(buffers)
			if slow {
				time.Sleep(2 * time.Millisecond)
			}
		}
	}
	for l := range links {
		wg.Add(4)
		go send(dialers[l], l)
		go send(acceptors[l], l)
		go receive(acceptors[l], l, l%2 == 0)
		go receive(dialers[l], l, l%2 == 1)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}

// Datagrams that do not open are dropped however many arrive in one batch:
// only the authenticated message after them comes out, as sent.
func TestUDPDropsForgedDatagrams(t *testing.T) {
	p := channels(t, noise.UDP, noise.ChaChaPoly, noise.X25519)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	listener := p.dialer.RemoteAddr()
	next := p.dialer.dgramSeal.Next()
	for i := range packetbuf.BatchSize + 12 {
		forged := make([]byte, wire.CompactUDPHeader, wire.CompactUDPHeader+64)
		wire.PutShortUDP(forged, p.dialer.short, next+1+uint64(i))
		forged = append(forged, bytes.Repeat([]byte{0xaa}, 64)...)
		if _, err := conn.WriteTo(forged, listener); err != nil {
			t.Fatal(err)
		}
	}
	message := []byte{wire.MsgPing, 9, 9, 9}
	datagramFrom(t, p.dialer, next, conn, listener, message)
	buffers, err := p.acceptor.ReceiveOwnedBatch(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer packetbuf.ReleaseAll(buffers)
	if len(buffers) != 1 || !bytes.Equal(buffers[0].Data, message) {
		var got [][]byte
		for _, b := range buffers {
			got = append(got, b.Data)
		}
		t.Fatalf("received %x, want only %x", got, message)
	}
}

// authorizeOnly lets in the peer whose Ed25519 key is pub alone.
func authorizeOnly(pub ed25519.PublicKey) Authorize {
	return func(in noise.Initiation) (ed25519.PublicKey, error) {
		x, _ := noise.Ed25519PublicToX25519(pub)
		if in.Peer != x {
			return nil, errors.New("not allowed")
		}
		return pub, nil
	}
}

// Two nodes that dial each other at once, on one UDP socket pair or on one
// hole-punched TCP connection, complete two independent handshakes: two
// Links with their own IDs, each carrying messages both ways.
func TestCrossHandshake(t *testing.T) {
	type side struct {
		key  ed25519.PrivateKey
		peer ed25519.PublicKey
	}
	x, y := side{dialerKey, acceptorPub}, side{acceptorKey, dialerPub}
	run := func(t *testing.T, kind noise.Carrier, dial func(s side) (carrier.Conn, error), accept func(s side) (carrier.Conn, error)) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		type result struct {
			ch  *NoiseChannel
			err error
		}
		results := make([]chan result, 4)
		for i := range results {
			results[i] = make(chan result, 1)
		}
		for i, s := range []side{x, y} {
			go func() {
				conn, err := dial(s)
				if err == nil {
					var ch *NoiseChannel
					ch, err = DialChannel(ctx, conn, DialConfig{Identity: s.key, Peer: s.peer, Suite: noise.ChaChaPoly, KEX: noise.X25519, Carrier: kind})
					results[2*i] <- result{ch, err}
					return
				}
				results[2*i] <- result{nil, err}
			}()
			go func() {
				conn, err := accept(s)
				if err == nil {
					var ch *NoiseChannel
					ch, err = AcceptChannel(ctx, conn, kind, s.key, nil, authorizeOnly(s.peer))
					results[2*i+1] <- result{ch, err}
					return
				}
				results[2*i+1] <- result{nil, err}
			}()
		}
		var ch [4]*NoiseChannel // x dialed, x accepted, y dialed, y accepted
		for i := range ch {
			r := <-results[i]
			if r.err != nil {
				t.Fatalf("handshake %d: %v", i, r.err)
			}
			ch[i] = r.ch
			t.Cleanup(func() { r.ch.Close() })
		}
		// x's dial is y's accept, and the other way round.
		if ch[0].keys.LinkID != ch[3].keys.LinkID || ch[2].keys.LinkID != ch[1].keys.LinkID {
			t.Fatal("a dial and its accept disagree on the Link")
		}
		if ch[0].keys.LinkID == ch[2].keys.LinkID {
			t.Fatal("the two handshakes made one Link")
		}
		for _, p := range [][2]int{{0, 3}, {3, 0}, {2, 1}, {1, 2}} {
			roundTrip(t, ch[p[0]], ch[p[1]], [][]byte{{wire.MsgPing, byte(p[0]), byte(p[1])}})
		}
	}
	t.Run("udp", func(t *testing.T) {
		ctx := context.Background()
		listen := func() *carrier.UDP {
			hub, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { hub.Close() })
			return hub
		}
		hubX, hubY := listen(), listen()
		hubs := func(s side) (own, peer *carrier.UDP) {
			if bytes.Equal(s.key, x.key) {
				return hubX, hubY
			}
			return hubY, hubX
		}
		run(t, noise.UDP, func(s side) (carrier.Conn, error) {
			own, peer := hubs(s)
			return own.Dial(netip.MustParseAddrPort(peer.LocalAddr().String()))
		}, func(s side) (carrier.Conn, error) {
			own, _ := hubs(s)
			return own.Accept(ctx)
		})
	})
	t.Run("punched tcp", func(t *testing.T) {
		a, b := tcpConns(t)
		streams := map[bool]*carrier.Stream{true: carrier.NewStream(a, true), false: carrier.NewStream(b, true)}
		isX := func(s side) bool { return bytes.Equal(s.key, x.key) }
		run(t, noise.TCP, func(s side) (carrier.Conn, error) {
			return streams[isX(s)].Open(StreamIndex(s.key.Public().(ed25519.PublicKey), s.peer))
		}, func(s side) (carrier.Conn, error) {
			return streams[isX(s)].Accept(context.Background())
		})
	})
}

// Links on one punched connection under random message sizes, reading
// paces and closing times: a Link left open gets every message whole and in
// order, a closed one an ordered prefix, none overruns its credit, and all
// of it ends in time.
func TestSharedConnectionProperties(t *testing.T) {
	// About 480 KiB a Link, past its first 256 KiB of credit.
	const links, messages = 4, 120
	for seed := range uint64(12) {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			rng := rand.New(rand.NewPCG(seed, 7))
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			dialers, acceptors, _ := sharedLinks(t, ctx, links)
			for _, d := range dialers {
				go func() {
					for {
						buffers, err := d.ReceiveOwnedBatch(ctx)
						packetbuf.ReleaseAll(buffers)
						if err != nil {
							return
						}
					}
				}()
			}
			sizes := make([][]int, links)
			closeAfter := make([]int, links) // messages sent before closing; messages: never
			pace := make([]time.Duration, links)
			for i := range links {
				for range messages {
					sizes[i] = append(sizes[i], 1+rng.IntN(8<<10))
				}
				closeAfter[i] = messages
				if rng.IntN(3) == 0 {
					closeAfter[i] = rng.IntN(messages)
				}
				pace[i] = time.Duration(rng.IntN(3)) * time.Millisecond
			}
			message := func(link, n int) []byte {
				m := make([]byte, sizes[link][n])
				m[0] = wire.MsgData
				for j := 1; j < len(m); j++ {
					m[j] = byte(link*31 + n + j)
				}
				return m
			}
			errs := make(chan error, 2*links)
			for i := range links {
				go func() {
					for n := range closeAfter[i] {
						if err := dialers[i].Send(ctx, message(i, n)); err != nil {
							errs <- fmt.Errorf("link %d send %d: %w", i, n, err)
							return
						}
					}
					if closeAfter[i] < messages {
						dialers[i].Close()
					}
					errs <- nil
				}()
				go func() {
					got := 0
					for got < closeAfter[i] {
						buffers, err := acceptors[i].ReceiveOwnedBatch(ctx)
						for _, b := range buffers {
							if got < messages && !bytes.Equal(b.Data, message(i, got)) {
								err = fmt.Errorf("link %d message %d changed or out of order", i, got)
							}
							got++
						}
						packetbuf.ReleaseAll(buffers)
						if errors.Is(err, carrier.ErrCreditOverrun) {
							errs <- fmt.Errorf("link %d overran its credit", i)
							return
						}
						if err != nil {
							if closeAfter[i] < messages {
								break // closed: what came is a prefix
							}
							errs <- fmt.Errorf("link %d after %d messages: %w", i, got, err)
							return
						}
						time.Sleep(pace[i])
					}
					errs <- nil
				}()
			}
			for range 2 * links {
				if err := <-errs; err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

// Messages whose sealed sizes add up to the credit exactly are all sent at
// once, without an overrun at the receiver; the next waits until the
// receiver read enough to grant more.
func TestCreditEndsOnAFrameBoundary(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dialers, acceptors, _ := sharedLinks(t, ctx, 1)
	d, a := dialers[0], acceptors[0]
	go func() {
		for {
			buffers, err := d.ReceiveOwnedBatch(ctx)
			packetbuf.ReleaseAll(buffers)
			if err != nil {
				return
			}
		}
	}()
	const sealed = 8192
	count := creditWindow / sealed
	message := func(i int) []byte {
		m := bytes.Repeat([]byte{byte(i)}, sealed-noise.TagSize)
		m[0] = wire.MsgData
		return m
	}
	for i := range count {
		sendCtx, sendCancel := context.WithTimeout(ctx, time.Second)
		err := d.Send(sendCtx, message(i))
		sendCancel()
		if err != nil {
			t.Fatalf("message %d of the %d the credit covers: %v", i, count, err)
		}
	}
	sendCtx, sendCancel := context.WithTimeout(ctx, 200*time.Millisecond)
	if err := d.Send(sendCtx, message(count)); err == nil {
		t.Fatal("a message past the credit was sent before the receiver read")
	}
	sendCancel()
	next := make(chan error, 1)
	go func() { next <- d.Send(ctx, message(count)) }()
	for got := 0; got <= count; {
		buffers, err := a.ReceiveOwnedBatch(ctx)
		if err != nil {
			t.Fatalf("after %d messages: %v", got, err)
		}
		for _, b := range buffers {
			if !bytes.Equal(b.Data, message(got)) {
				t.Fatalf("message %d changed", got)
			}
			got++
		}
		packetbuf.ReleaseAll(buffers)
	}
	if err := <-next; err != nil {
		t.Fatal(err)
	}
}

func TestCompactCounterRecovery(t *testing.T) {
	p := channels(t, noise.UDP, noise.AES128GCM, noise.X25519)
	if p.dialer.short == 0 || p.acceptor.short == 0 {
		t.Fatal("no compact UDP")
	}
	const base = uint64(1<<36 + 33)
	seal := func(n uint64, full bool) []byte {
		h := make([]byte, wire.SyncUDPHeader)
		msg := wire.AppendPing(nil, 1, 0)
		if full {
			wire.PutSyncUDP(h, p.dialer.short, n)
		} else {
			h = h[:wire.CompactUDPHeader]
			wire.PutShortUDP(h, p.dialer.short, n)
			msg = []byte{0xa0, 0x45}
		}
		return p.dialer.dgramSeal.Seal(h, n, h, msg)
	}
	open := func(raw []byte) []byte {
		plain, err := p.acceptor.open(context.Background(), raw)
		if err != nil {
			t.Fatal(err)
		}
		return plain
	}
	if open(seal(base, false)) != nil {
		t.Fatal("accepted wrong counter")
	}
	forged := seal(base, true)
	forged[4] ^= 1
	if open(forged) != nil {
		t.Fatal("forged sync")
	}
	if open(seal(base, true)) == nil || open(seal(base, true)) != nil {
		t.Fatal("sync/replay")
	}
	if !bytes.Equal(open(seal(base+1, false)), []byte{wire.MsgIP, 32, 0x45}) {
		t.Fatal("failed to resume")
	}
}

func TestCompactCredit(t *testing.T) {
	c := newCredit(nil, nil)
	c.compact = true
	data := []byte{wire.MsgIP, 32, 0x45}
	if _, err := c.take(context.Background(), [][]byte{data}); err != nil {
		t.Fatal(err)
	}
	c.consumed(data)
	if c.taken != 18 || c.sent != 18 {
		t.Fatal(c.taken, c.sent)
	}
}

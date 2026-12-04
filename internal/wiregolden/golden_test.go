// Package wiregolden pins the exact bytes the current implementation puts on
// the wire. A refactor must reproduce every sample byte for byte; regenerate
// with -update only when the wire format is meant to change.
package wiregolden

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"github.com/eddiexyang/graphnet/internal/wire"
)

var update = flag.Bool("update", false, "rewrite testdata/golden.txt")

const (
	networkID   = model.ID("0123456789abcdef0123456789abcdef")
	edgeID      = model.ID("fedcba9876543210fedcba9876543210")
	initiatorID = model.ID("11111111111111111111111111111111")
	responderID = model.ID("22222222222222222222222222222222")
	timestamp   = uint64(1_700_000_000_000_000_000)
)

var (
	initiatorKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, 32))
	responderKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x22}, 32))
)

// samples collects named byte strings in insertion order.
type samples struct {
	mu    sync.Mutex
	names []string
	data  map[string][]byte
}

func (s *samples) add(name string, b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = map[string][]byte{}
	}
	if _, ok := s.data[name]; ok {
		panic("duplicate sample " + name)
	}
	s.names = append(s.names, name)
	s.data[name] = bytes.Clone(b)
}

func (s *samples) check(t *testing.T, file string) {
	t.Helper()
	path := "testdata/" + file
	if *update {
		var out strings.Builder
		for _, n := range s.names {
			fmt.Fprintf(&out, "%s %s\n", n, hex.EncodeToString(s.data[n]))
		}
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatalf("missing golden file (run with -update on the baseline): %v", err)
	}
	defer f.Close()
	want := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		name, value, _ := strings.Cut(sc.Text(), " ")
		want[name] = value
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	for _, n := range s.names {
		w, ok := want[n]
		if !ok {
			t.Errorf("%s: not in golden file", n)
			continue
		}
		if got := hex.EncodeToString(s.data[n]); got != w {
			t.Errorf("%s: wire bytes changed\n got %s\nwant %s", n, got, w)
		}
		delete(want, n)
	}
	var missing []string
	for n := range want {
		missing = append(missing, n)
	}
	sort.Strings(missing)
	for _, n := range missing {
		t.Errorf("%s: golden sample no longer produced", n)
	}
}

func config(kex model.KeyExchange, suite model.CipherSuite, kind model.Transport, initiator bool) noise.Config {
	c := noise.Config{Network: networkID.Wire(), Edge: edgeID.Wire(), Carrier: noise.Carrier(kind), KEX: noise.KEX(kex), Suite: noise.Suite(suite), Timestamp: timestamp}
	if initiator {
		c.Local, c.Peer, c.Identity, c.PeerIdentity, c.Initiator = initiatorID.Wire(), responderID.Wire(), initiatorKey, responderKey.Public().(ed25519.PublicKey), true
	} else {
		c.Local, c.Peer, c.Identity, c.PeerIdentity = responderID.Wire(), initiatorID.Wire(), responderKey, initiatorKey.Public().(ed25519.PublicKey)
	}
	return c
}

var (
	kexes  = []model.KeyExchange{model.KEXX25519, model.KEXX25519MLKEM768, model.KEXX25519MLKEM1024, model.KEXMLKEM768, model.KEXMLKEM1024}
	suites = []model.CipherSuite{model.ChaCha20Poly1305, model.AES256GCM, model.AES128GCM, model.XChaCha20Poly1305}
)

// TestHandshakeAndSession pins Noise messages and every encryption form for
// each key exchange and cipher suite.
func TestHandshakeAndSession(t *testing.T) {
	var s samples
	for _, kex := range kexes {
		for _, suite := range suites {
			name := string(kex) + "/" + string(suite)
			cryptotest.SetGlobalRandom(t, 1)
			hs, err := noise.NewHandshake(config(kex, suite, model.UDP, true))
			if err != nil {
				t.Fatal(name, err)
			}
			msg1, _, err := hs.Write()
			if err != nil {
				t.Fatal(name, err)
			}
			msg2, rs, err := noise.RespondHandshake(responderKey, msg1, nil, func(noise.ClientHello) (noise.Config, error) {
				return config(kex, suite, model.UDP, false), nil
			})
			if err != nil {
				t.Fatal(name, err)
			}
			is, err := hs.Read(msg2)
			if err != nil {
				t.Fatal(name, err)
			}
			s.add(name+"/msg1", msg1)
			s.add(name+"/msg2", msg2)
			s.add(name+"/session_id", []byte(is.ID()))
			for i, p := range []string{"first i2r", "second i2r"} {
				c, err := is.Seal([]byte(p))
				if err != nil {
					t.Fatal(err)
				}
				s.add(fmt.Sprintf("%s/seal_i2r_%d", name, i), c)
				if got, err := rs.Open(c); err != nil || string(got) != p {
					t.Fatalf("%s open: %v", name, err)
				}
			}
			c, err := rs.Seal([]byte("reply r2i"))
			if err != nil {
				t.Fatal(err)
			}
			s.add(name+"/seal_r2i", c)
			dst := make([][]byte, 3)
			if err := is.SealBatchAppend(dst, [][]byte{[]byte("b0"), []byte("b1"), bytes.Repeat([]byte("x"), 1000)}); err != nil {
				t.Fatal(err)
			}
			for i, d := range dst {
				s.add(fmt.Sprintf("%s/batch_%d", name, i), d)
			}
			sub, err := is.NewSubstreamCipher(4)
			if err != nil {
				t.Fatal(err)
			}
			rec, err := sub.SealRecordInPlace(make([]byte, 0, 64), 10, []byte("abc"))
			if err != nil {
				t.Fatal(err)
			}
			s.add(name+"/substream_record", rec)
		}
	}
	s.check(t, "handshake.txt")
}

// capture records everything written to a connection.
type capture struct {
	net.Conn
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *capture) Write(b []byte) (int, error) {
	c.mu.Lock()
	c.buf.Write(b)
	c.mu.Unlock()
	return c.Conn.Write(b)
}

func (c *capture) bytes() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.buf.Bytes())
}

// tcpPair returns both ends of a loopback TCP connection.
func tcpPair(t testing.TB) (net.Conn, net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	type res struct {
		c   net.Conn
		err error
	}
	ch := make(chan res, 1)
	go func() { c, err := l.Accept(); ch <- res{c, err} }()
	a, err := net.Dial("tcp4", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	r := <-ch
	if r.err != nil {
		t.Fatal(r.err)
	}
	return a, r.c
}

// TestStreamCarrier pins a full TCP-style exchange: header-protected framing,
// handshake and data messages, in both directions.
func TestStreamCarrier(t *testing.T) {
	var s samples
	for _, suite := range suites {
		cryptotest.SetGlobalRandom(t, 2)
		a, b := tcpPair(t)
		ca, cb := &capture{Conn: a}, &capture{Conn: b}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		accepted := make(chan *link.NoiseChannel, 1)
		go func() {
			ch, err := link.AcceptChannel(ctx, carrier.NewStream(cb), noise.TCP, responderKey, nil, func(noise.ClientHello) (noise.Config, error) {
				return config(model.KEXX25519, suite, model.TCP, false), nil
			})
			if err != nil {
				t.Error(err)
			}
			accepted <- ch
		}()
		dialer, err := link.DialChannel(ctx, carrier.NewStream(ca), config(model.KEXX25519, suite, model.TCP, true))
		if err != nil {
			t.Fatal(err)
		}
		acceptor := <-accepted
		if acceptor == nil {
			t.FailNow()
		}
		for _, m := range []string{"\x00{\"intro\":1}", "\x02ping-payload-17b"} {
			if err := dialer.Send(ctx, []byte(m)); err != nil {
				t.Fatal(err)
			}
			if got, err := acceptor.Receive(ctx); err != nil || string(got) != m {
				t.Fatalf("receive: %q %v", got, err)
			}
		}
		if err := acceptor.SendBatch(ctx, [][]byte{[]byte("\x03pong"), []byte("\x10\x20ip")}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			if _, err := dialer.Receive(ctx); err != nil {
				t.Fatal(err)
			}
		}
		s.add("tcp/"+string(suite)+"/dialer_to_acceptor", ca.bytes())
		s.add("tcp/"+string(suite)+"/acceptor_to_dialer", cb.bytes())
		dialer.Close()
		acceptor.Close()
		cancel()
	}
	s.check(t, "stream.txt")
}

// TestUDPCarrier pins every datagram of a UDP exchange through a recording relay.
func TestUDPCarrier(t *testing.T) {
	var s samples
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cryptotest.SetGlobalRandom(t, 3)
	hubA, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hubA.Close()
	hubB, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hubB.Close()
	hubA.EnableHeaderProtection(initiatorKey.Public().(ed25519.PublicKey))
	hubB.EnableHeaderProtection(responderKey.Public().(ed25519.PublicKey))
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	addrA := netip.MustParseAddrPort(hubA.LocalAddr().String())
	addrB := netip.MustParseAddrPort(hubB.LocalAddr().String())
	var mu sync.Mutex
	var toB, toA [][]byte
	seen := map[string]bool{}
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := relay.ReadFromUDPAddrPort(buf)
			if err != nil {
				return
			}
			pkt := bytes.Clone(buf[:n])
			mu.Lock()
			fresh := !seen[string(pkt)]
			seen[string(pkt)] = true
			to := addrB
			if from == addrB {
				to = addrA
				if fresh {
					toA = append(toA, pkt)
				}
			} else if fresh {
				toB = append(toB, pkt)
			}
			mu.Unlock()
			relay.WriteToUDPAddrPort(pkt, to)
		}
	}()
	accepted := make(chan *link.NoiseChannel, 1)
	go func() {
		d, err := hubB.Accept(ctx)
		if err != nil {
			t.Error(err)
			accepted <- nil
			return
		}
		ch, err := link.AcceptChannel(ctx, d, noise.UDP, responderKey, nil, func(noise.ClientHello) (noise.Config, error) {
			return config(model.KEXX25519, model.ChaCha20Poly1305, model.UDP, false), nil
		})
		if err != nil {
			t.Error(err)
		}
		accepted <- ch
	}()
	d, err := hubA.Dial(netip.MustParseAddrPort(relay.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	dialer, err := link.DialChannel(ctx, d, config(model.KEXX25519, model.ChaCha20Poly1305, model.UDP, true))
	if err != nil {
		t.Fatal(err)
	}
	acceptor := <-accepted
	if acceptor == nil {
		t.FailNow()
	}
	if err := dialer.Send(ctx, []byte("\x00{\"intro\":1}")); err != nil {
		t.Fatal(err)
	}
	if _, err := acceptor.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	if err := acceptor.Send(ctx, []byte("\x03pong")); err != nil {
		t.Fatal(err)
	}
	if _, err := dialer.Receive(ctx); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	for i, p := range toB {
		s.add(fmt.Sprintf("udp/to_acceptor_%d", i), p)
	}
	for i, p := range toA {
		s.add(fmt.Sprintf("udp/to_dialer_%d", i), p)
	}
	mu.Unlock()
	s.check(t, "udp.txt")
}

// TestEncoders pins pure encoders above the Link.
func TestEncoders(t *testing.T) {
	var s samples
	frame, err := wire.AppendOverlay(nil, wire.OverlayHeader{Kind: wire.OverlaySessionReplay, Network: networkID.Wire(), Source: initiatorID.Wire(), Destination: responderID.Wire(), HopLimit: 32, Epoch: 1, Flow: 2, Sequence: 3}, []byte("0123456789abcdef0123"))
	if err != nil {
		t.Fatal(err)
	}
	s.add("overlay/session_replay", frame)
	var req bytes.Buffer
	if err := streamproxy.WriteRequest(&req, streamproxy.Request{Network: networkID, Source: initiatorID, Destination: responderID, From: netip.MustParseAddrPort("100.64.0.1:40000"), To: netip.MustParseAddrPort("100.64.0.2:443"), Hops: 31, Seq: 12345, Gen: 2, Down: 10, Up: 20, At: true, Conn: streamproxy.SessionID{1, 2, 3}}); err != nil {
		t.Fatal(err)
	}
	s.add("streamproxy/request", req.Bytes())
	s.check(t, "encoders.txt")
}

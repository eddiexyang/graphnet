// Package wiregolden pins the exact bytes GraphNet puts on the wire. A
// change must reproduce every sample byte for byte; regenerate with -update
// only when the wire format is meant to change.
package wiregolden

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"testing/cryptotest"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"github.com/eddiexyang/graphnet/internal/wire"
	"golang.org/x/crypto/blake2s"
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

var suites = []noise.Suite{noise.ChaChaPoly, noise.AESGCM, noise.AES128GCM}

func handshake(t testing.TB, suite noise.Suite, kex noise.KEX) ([]byte, []byte, noise.Result, noise.Result) {
	t.Helper()
	return carrierHandshake(t, noise.UDP, suite, kex, 0x01020304, 0x05060708, nil, nil)
}

// carrierHandshake runs a handshake on carrier with the given indexes and
// carrier parameters of each side.
func carrierHandshake(t testing.TB, carrier noise.Carrier, suite noise.Suite, kex noise.KEX, index, peerIndex uint32, params, peerParams []byte) ([]byte, []byte, noise.Result, noise.Result) {
	t.Helper()
	i, err := noise.NewInitiator(noise.InitiatorConfig{Identity: initiatorKey, Peer: responderKey.Public().(ed25519.PublicKey), Suite: suite, KEX: kex, Carrier: carrier, Index: index, Parameters: params, Timestamp: timestamp})
	if err != nil {
		t.Fatal(err)
	}
	msg1, err := i.Message1()
	if err != nil {
		t.Fatal(err)
	}
	msg2, rr, err := noise.Respond(responderKey, suite, carrier, msg1, nil, func(noise.Initiation) (noise.Response, error) {
		return noise.Response{Index: peerIndex, Parameters: peerParams}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ir, err := i.ReadMessage2(msg2)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(i.ZeroRTT(), rr.ZeroRTT) || (kex == noise.X25519) != (len(rr.ZeroRTT) == 32) {
		t.Fatalf("%s: 0-RTT secrets %x and %x", kex.Name(), i.ZeroRTT(), rr.ZeroRTT)
	}
	return msg1, msg2, ir, rr
}

// handshakeHashes computes h0 to h7 from the messages alone, as the design
// states them: the hash chain needs nothing secret.
func handshakeHashes(t testing.TB, suite noise.Suite, carrier noise.Carrier, msg1, msg2 []byte) [8][32]byte {
	t.Helper()
	names := map[noise.Suite]string{
		noise.ChaChaPoly: "Noise_IK_25519_ChaChaPoly_BLAKE2s",
		noise.AESGCM:     "Noise_IK_25519_AESGCM_BLAKE2s",
		noise.AES128GCM:  "Noise_IK_25519_AES128GCM_BLAKE2s",
	}
	rs, err := noise.Ed25519PublicToX25519(responderKey.Public().(ed25519.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	mix := func(h [32]byte, data []byte) [32]byte { return blake2s.Sum256(append(h[:], data...)) }
	var hs [8][32]byte
	hs[0] = blake2s.Sum256([]byte(names[suite]))
	hs[1] = mix(hs[0], append([]byte("GraphNet peer v3\x00"), byte(carrier)))
	hs[2] = mix(hs[1], rs[:])
	hs[3] = mix(hs[2], msg1[:32])
	hs[4] = mix(hs[3], msg1[32:80])
	hs[5] = mix(hs[4], msg1[80:])
	hs[6] = mix(hs[5], msg2[:32])
	hs[7] = mix(hs[6], msg2[32:])
	return hs
}

// TestHandshake pins messages 1 and 2 and the keys of every suite and key
// exchange, with randomness fixed.
func TestHandshake(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 1)
	var s samples
	for _, suite := range suites {
		for kex := noise.X25519; kex <= noise.MLKEM1024; kex++ {
			name := fmt.Sprintf("%d/%s/", suite, kex.Name())
			msg1, msg2, ir, rr := handshake(t, suite, kex)
			s.add(name+"msg1", msg1)
			s.add(name+"msg2", msg2)
			s.add(name+"i2r", ir.Send[:])
			s.add(name+"r2i", rr.Send[:])
			s.add(name+"link_id", ir.LinkID[:])
			if kex == noise.X25519 {
				s.add(name+"0rtt", rr.ZeroRTT)
			}
			hashes := handshakeHashes(t, suite, noise.UDP, msg1, msg2)
			if hashes[7] != ir.LinkID || hashes[7] != rr.LinkID {
				t.Fatalf("%s: h7 %x, Link ID %x", name, hashes[7], ir.LinkID)
			}
			for i, h := range hashes {
				s.add(fmt.Sprintf("%sh%d", name, i), h[:])
			}
		}
	}
	// On QUIC the client's Initial CRYPTO data is its suite and message 1,
	// the server's message 2; each carries transport parameters, and the
	// keys are the 1-RTT secrets.
	clientParams, serverParams := []byte{0x04, 0x04, 0x80, 0x10, 0x00, 0x00}, []byte{0x01, 0x02, 0x7d, 0x00}
	for _, suite := range suites {
		for _, kex := range []noise.KEX{noise.X25519, noise.X25519MLKEM768} {
			name := fmt.Sprintf("quic/%d/%s/", suite, kex.Name())
			msg1, msg2, ir, rr := carrierHandshake(t, noise.QUIC, suite, kex, 0, 0, clientParams, serverParams)
			if !bytes.Equal(ir.PeerParameters, serverParams) || !bytes.Equal(rr.PeerParameters, clientParams) {
				t.Fatal("transport parameters changed")
			}
			s.add(name+"crypto_client", append([]byte{byte(suite)}, msg1...))
			s.add(name+"crypto_server", msg2)
			s.add(name+"client_secret", ir.Send[:])
			s.add(name+"server_secret", rr.Send[:])
		}
	}
	s.check(t, "handshake.txt")
}

// TestFrames pins each carrier's frames around fixed keys.
func TestFrames(t *testing.T) {
	cryptotest.SetGlobalRandom(t, 2)
	var s samples
	msg1, msg2, ir, _ := handshake(t, noise.AES128GCM, noise.X25519)
	message := []byte{wire.MsgIP, 64, 0x45, 0, 0, 20}
	s.add("udp/init", wire.AppendUDPInit(nil, byte(noise.AES128GCM), msg1))
	s.add("udp/resp", wire.AppendUDPResp(nil, 0x01020304, msg2))
	dgram, _ := noise.NewDatagramSealer(ir.Suite, ir.Send)
	for range 2 {
		n := dgram.Next()
		header := make([]byte, wire.UDPDataHeaderSize)
		wire.PutUDPDataHeader(header, 0x05060708, uint32(n))
		s.add(fmt.Sprintf("udp/data/%d", n), dgram.Seal(header, n, header, message))
	}
	stream, _ := noise.NewStreamSealer(ir.Suite, ir.Send)
	for i := range 2 {
		header := make([]byte, wire.StreamHeaderSize)
		wire.PutStreamHeader(header, 0x80000001, len(message)+noise.TagSize)
		s.add(fmt.Sprintf("tcp/data/%d", i), stream.Seal(header, header, message))
	}
	ws, _ := noise.NewStreamSealer(ir.Suite, ir.Send)
	header := []byte{0x80, 0, 0, 1}
	s.add("ws/data/0", ws.Seal(header, header, message))
	s.check(t, "frames.txt")
}

// TestLinkMessages pins the bootstrap and connection-sharing messages.
func TestLinkMessages(t *testing.T) {
	var s samples
	hello := wire.Hello{Network: networkID.Wire(), Edge: edgeID.Wire(), Candidate: initiatorID.Wire(), Endpoint: responderID.Wire(), HeartbeatMS: 1000, Target: []byte{192, 0, 2, 1}}
	s.add("hello", wire.AppendHello(nil, hello))
	s.add("hello_ack", wire.AppendHelloAck(nil))
	s.add("credit", wire.AppendCredit(nil, 512<<10))
	for _, reason := range []byte{wire.CloseNormal, wire.CloseProtocol, wire.CloseRetired, wire.CloseCredit} {
		s.add(fmt.Sprintf("close/%d", reason), wire.AppendClose(nil, reason))
	}
	s.add("ping", wire.AppendPing(nil, 7, 6))
	s.add("pong", wire.AppendPong(nil, 7))
	term := [16]byte{0xa, 0xb, 0xc}
	for _, kind := range []byte{wire.MsgPrepare, wire.MsgAccept, wire.MsgCommit, wire.MsgConfirm} {
		s.add(fmt.Sprintf("selection/%d", kind), wire.AppendSelection(nil, wire.Selection{Kind: kind, Term: term, Sequence: 9}))
	}
	s.add("path", wire.AppendPath(nil, false, "198.51.100.7:24752"))
	s.add("path/ack", wire.AppendPath(nil, true, "[2001:db8::7]:24752"))
	linkID := [32]byte{1, 2, 3, 4, 31: 0xff}
	s.add("retire", wire.AppendRetire(nil, linkID, false))
	s.add("retired", wire.AppendRetire(nil, linkID, true))
	s.add("size_probe", wire.AppendSizeProbe(nil, 3, false))
	s.add("size_probe_reply", wire.AppendSizeProbe(nil, 3, true))
	s.add("hop_delivered", wire.AppendHopDelivered(nil, wire.HopDelivered{Stream: 4, Consumed: 1 << 20, Delivered: 1<<20 - 5, FinConsumed: true, Explicit: true}))
	packet := []byte{0x45, 0, 0, 20, 0, 0, 0x40, 0, 64, 6, 0, 0, 100, 64, 0, 1, 100, 64, 0, 2}
	s.add("ip", wire.AppendIP(nil, 63, packet))
	replay, err := wire.AppendOverlay(nil, wire.OverlayHeader{Kind: wire.OverlaySessionReplay, Network: networkID.Wire(), Source: initiatorID.Wire(), Destination: responderID.Wire(), HopLimit: 32}, []byte("0123456789abcdef0123"))
	if err != nil {
		t.Fatal(err)
	}
	s.add("data", wire.AppendData(nil, replay))
	s.add("link_state", wire.AppendLinkState(nil, []byte(`{"network":"n"}`)))
	s.add("mux/data", append(wire.AppendMuxData(nil, 5, 1<<16, wire.MuxFin|wire.MuxEnd), "bytes"...))
	s.add("mux/ack", wire.AppendMuxAck(nil, 5, wire.MuxAckFields{Received: 100, Limit: 1 << 20, Consumed: 90}))
	s.add("mux/ack_relay", wire.AppendMuxAck(nil, 5, wire.MuxAckFields{Received: 100, Limit: 1 << 20, Consumed: 90, Delivered: 80, Relay: true}))
	s.add("mux/reset", wire.AppendMuxReset(nil, 5, false))
	s.add("mux/reset_abort", wire.AppendMuxReset(nil, 5, true))
	s.check(t, "link.txt")
}

// TestEncoders pins pure encoders above the Link.
func TestEncoders(t *testing.T) {
	var s samples
	frame, err := wire.AppendOverlay(nil, wire.OverlayHeader{Kind: wire.OverlaySessionReplay, Network: networkID.Wire(), Source: initiatorID.Wire(), Destination: responderID.Wire(), HopLimit: 32}, []byte("0123456789abcdef0123"))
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

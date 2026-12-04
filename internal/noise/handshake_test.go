package noise

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
)

func key(seed byte) ed25519.PrivateKey {
	s := make([]byte, ed25519.SeedSize)
	s[0] = seed
	return ed25519.NewKeyFromSeed(s)
}

var (
	initiatorKey = key(1)
	responderKey = key(2)
)

func initiator(t testing.TB, suite Suite, kex KEX, carrier Carrier) *Initiator {
	t.Helper()
	i, err := NewInitiator(InitiatorConfig{Identity: initiatorKey, Peer: responderKey.Public().(ed25519.PublicKey), Suite: suite, KEX: kex, Carrier: carrier, Index: 7, Parameters: []byte("cp-i")})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

func accept(kex KEX) func(Initiation) (Response, error) {
	return func(in Initiation) (Response, error) {
		if in.KEX != kex {
			return Response{}, errors.New("kex not allowed")
		}
		return Response{Index: 9, Parameters: []byte("cp-r")}, nil
	}
}

func handshake(t testing.TB, suite Suite, kex KEX) (Result, Result, []byte, []byte) {
	t.Helper()
	i := initiator(t, suite, kex, UDP)
	msg1, err := i.Message1()
	if err != nil {
		t.Fatal(err)
	}
	msg2, rr, err := Respond(responderKey, suite, UDP, msg1, &ReplayFilter{}, accept(kex))
	if err != nil {
		t.Fatal(err)
	}
	ir, err := i.ReadMessage2(msg2)
	if err != nil {
		t.Fatal(err)
	}
	return ir, rr, msg1, msg2
}

func TestHandshakeAllSuitesAndKEX(t *testing.T) {
	sizes := map[KEX][2]int{X25519: {112, 55}, X25519MLKEM768: {1296, 1143}, X25519MLKEM1024: {1680, 1623}, MLKEM768: {1296, 1143}, MLKEM1024: {1680, 1623}}
	for _, suite := range []Suite{ChaChaPoly, AESGCM, AES128GCM} {
		for kex, size := range sizes {
			ir, rr, msg1, msg2 := handshake(t, suite, kex)
			// Without carrier parameters: e, s and P1, then e and P2.
			if len(msg1)-len("cp-i") != size[0] || len(msg2)-len("cp-r") != size[1] {
				t.Fatalf("suite %d %s: msg1 %d msg2 %d", suite, kex.Name(), len(msg1), len(msg2))
			}
			if ir.Send != rr.Receive || ir.Receive != rr.Send || ir.Send == ir.Receive || ir.LinkID != rr.LinkID {
				t.Fatalf("suite %d %s: keys disagree", suite, kex.Name())
			}
			if ir.PeerIndex != 9 || rr.PeerIndex != 7 || string(ir.PeerParameters) != "cp-r" || string(rr.PeerParameters) != "cp-i" {
				t.Fatalf("payloads %+v %+v", ir, rr)
			}
			if ir.ZeroRTT != rr.ZeroRTT {
				t.Fatal("0-RTT secrets disagree")
			}
			_, ipub, _ := Ed25519PrivateToX25519(initiatorKey)
			if rr.Peer != [32]byte(ipub) {
				t.Fatal("responder did not learn the initiator")
			}
		}
	}
}

// Nothing in the handshake reveals either identity.
func TestHandshakeHidesIdentities(t *testing.T) {
	_, _, msg1, msg2 := handshake(t, AES128GCM, X25519)
	wire := append(bytes.Clone(msg1), msg2...)
	_, ix, _ := Ed25519PrivateToX25519(initiatorKey)
	_, rx, _ := Ed25519PrivateToX25519(responderKey)
	for _, k := range [][]byte{initiatorKey.Public().(ed25519.PublicKey), responderKey.Public().(ed25519.PublicKey), ix[:], rx[:]} {
		if bytes.Contains(wire, k) {
			t.Fatal("handshake leaks a static key")
		}
	}
}

func TestHandshakeRejects(t *testing.T) {
	i := initiator(t, ChaChaPoly, X25519, UDP)
	msg1, _ := i.Message1()
	for name, try := range map[string]func() error{
		"other suite": func() error {
			_, _, err := Respond(responderKey, AESGCM, UDP, msg1, nil, accept(X25519))
			return err
		},
		"other carrier": func() error {
			_, _, err := Respond(responderKey, ChaChaPoly, TCP, msg1, nil, accept(X25519))
			return err
		},
		"other responder": func() error {
			_, _, err := Respond(key(3), ChaChaPoly, UDP, msg1, nil, accept(X25519))
			return err
		},
		"refused kex": func() error {
			_, _, err := Respond(responderKey, ChaChaPoly, UDP, msg1, nil, accept(MLKEM768))
			return err
		},
		"tampered": func() error {
			bad := bytes.Clone(msg1)
			bad[len(bad)-1] ^= 1
			_, _, err := Respond(responderKey, ChaChaPoly, UDP, bad, nil, accept(X25519))
			return err
		},
		"truncated": func() error {
			_, _, err := Respond(responderKey, ChaChaPoly, UDP, msg1[:50], nil, accept(X25519))
			return err
		},
	} {
		if try() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	replay := &ReplayFilter{}
	if _, _, err := Respond(responderKey, ChaChaPoly, UDP, msg1, replay, accept(X25519)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := Respond(responderKey, ChaChaPoly, UDP, msg1, replay, accept(X25519)); !errors.Is(err, ErrHandshakeReplay) {
		t.Fatalf("replayed message 1: %v", err)
	}
	if _, err := NewInitiator(InitiatorConfig{Identity: initiatorKey, Peer: initiatorKey.Public().(ed25519.PublicKey), Suite: ChaChaPoly}); err == nil {
		t.Fatal("handshake with self")
	}
	small := make([]byte, 32)
	small[0] = 1 // the identity point
	if _, err := NewInitiator(InitiatorConfig{Identity: initiatorKey, Peer: small, Suite: ChaChaPoly}); err == nil {
		t.Fatal("accepted a small-order peer key")
	}
}

func TestStreamCiphers(t *testing.T) {
	ir, rr, _, _ := handshake(t, AESGCM, X25519)
	s, _ := NewStreamSealer(ir.Suite, ir.Send)
	o, _ := NewStreamOpener(rr.Suite, rr.Receive)
	ad := []byte{0, 0, 0, 7, 0, 20}
	for i := range 3 {
		msg := []byte{byte(i), 1, 2, 3}
		sealed := s.Seal(nil, ad, msg)
		got, err := o.Open(ad, sealed)
		if err != nil || !bytes.Equal(got, msg) {
			t.Fatalf("message %d: %x %v", i, got, err)
		}
	}
	sealed := s.Seal(nil, ad, []byte("x"))
	s.Seal(nil, ad, []byte("skipped"))
	if _, err := o.Open(ad, s.Seal(nil, ad, []byte("out of order"))); err == nil {
		t.Fatal("opened a message out of order")
	}
	if _, err := o.Open(ad, sealed); err != nil {
		t.Fatal(err)
	}
}

func TestDatagramCounters(t *testing.T) {
	ir, rr, _, _ := handshake(t, ChaChaPoly, X25519)
	s, _ := NewDatagramSealer(ir.Suite, ir.Send)
	o, _ := NewDatagramOpener(rr.Suite, rr.Receive)
	seal := func(n uint64) []byte { return s.Seal(nil, n, []byte{3}, []byte("payload")) }
	open := func(n uint64, sealed []byte) (bool, error) {
		_, highest, err := o.Open(o.Counter(uint32(n)), []byte{3}, sealed)
		return highest, err
	}
	m0, m1, m2 := seal(0), seal(1), seal(2)
	if h, err := open(2, m2); err != nil || !h {
		t.Fatal("first message", err)
	}
	if h, err := open(0, m0); err != nil || h {
		t.Fatal("late message", h, err)
	}
	if _, err := open(0, m0); !errors.Is(err, ErrReplay) {
		t.Fatal("replay accepted", err)
	}
	if _, err := open(1, m1); err != nil {
		t.Fatal(err)
	}
	// A forged message does not move the window.
	if _, err := open(1<<20, append(bytes.Clone(m1), 0)); err == nil {
		t.Fatal("forgery opened")
	}
	if o.highest != 3 {
		t.Fatalf("highest %d after a forgery", o.highest)
	}
	old := seal(3)
	if _, err := open(3+ReplayWindow, seal(3+ReplayWindow)); err != nil {
		t.Fatal(err)
	}
	if _, err := open(3, old); !errors.Is(err, ErrReplay) {
		t.Fatal("message behind the window opened", err)
	}
}

// The counter is rebuilt across 2^32 boundaries, in both directions.
func TestCounterReconstruction(t *testing.T) {
	for _, tc := range []struct {
		highest uint64
		low     uint32
		want    uint64
	}{
		{0, 0, 0},
		{0, 5, 5},
		{1 << 32, 0xFFFFFFFF, 1<<32 - 1},
		{1<<32 - 2, 1, 1<<32 + 1},
		{5 << 32, 7, 5<<32 + 7},
		{5<<32 + 0x80000000, 0x7FFFFFFF, 5<<32 + 0x7FFFFFFF},
		{5<<32 + 0x80000000, 0, 6 << 32},
	} {
		o := DatagramOpener{highest: tc.highest}
		if got := o.Counter(tc.low); got != tc.want {
			t.Errorf("highest %#x low %#x: %#x, want %#x", tc.highest, tc.low, got, tc.want)
		}
	}
}

// Message 2 read in parts fails until whole, then succeeds.
func TestReadMessage2Retry(t *testing.T) {
	i := initiator(t, AESGCM, X25519MLKEM768, QUIC)
	msg1, _ := i.Message1()
	msg2, rr, err := Respond(responderKey, AESGCM, QUIC, msg1, nil, accept(X25519MLKEM768))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.ReadMessage2(msg2[:len(msg2)/2]); err == nil {
		t.Fatal("read half a message")
	}
	ir, err := i.ReadMessage2(msg2)
	if err != nil || ir.Send != rr.Receive {
		t.Fatal("whole message after a partial one", err)
	}
}

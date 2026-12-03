package secure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/flynn/noise"
	"golang.org/x/crypto/curve25519"
)

func noiseCipherStateForTest(t testing.TB, key [32]byte) *noise.CipherState {
	t.Helper()
	return noise.UnsafeNewCipherState(noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s), key, 0)
}

func configs(t testing.TB) (Config, Config) {
	t.Helper()
	apub, akey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bpub, bkey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	a := Config{Network: testutil.ID(1), Edge: testutil.ID(2), Local: testutil.ID(3), Peer: testutil.ID(4), Transport: model.UDP, Cipher: model.ChaCha20Poly1305, Identity: akey, PeerIdentity: bpub, Initiator: true}
	b := a
	b.Local, b.Peer = a.Peer, a.Local
	b.Identity = bkey
	b.PeerIdentity = apub
	b.Initiator = false
	return a, b
}

func establish(t testing.TB, a, b Config) (*Session, *Session) {
	t.Helper()
	initiator, err := NewHandshake(a)
	if err != nil {
		t.Fatal(err)
	}
	responder, err := NewHandshake(b)
	if err != nil {
		t.Fatal(err)
	}
	msg1, session, err := initiator.Write()
	if err != nil || session != nil {
		t.Fatal("first step", err)
	}
	if session, err := responder.Read(msg1); err != nil || session != nil {
		t.Fatal("first read", err)
	}
	msg2, bs, err := responder.Write()
	if err != nil || bs == nil {
		t.Fatal("second step", err)
	}
	as, err := initiator.Read(msg2)
	if err != nil || as == nil {
		t.Fatal("second read", err)
	}
	if as.ID() != bs.ID() {
		t.Fatal("session binding mismatch")
	}
	return as, bs
}

func TestEd25519ToX25519Consistency(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privX, pubX, err := Ed25519PrivateToX25519(priv)
	if err != nil {
		t.Fatal(err)
	}
	derived, err := curve25519.X25519(privX[:], curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(derived, pubX[:]) {
		t.Fatal("X25519 basepoint scalar mult disagrees with Montgomery public key")
	}
	gotPubX, err := Ed25519PublicToX25519(pub)
	if err != nil || gotPubX != pubX {
		t.Fatal("public key conversion mismatch")
	}
}

func TestAuthenticatedSessions(t *testing.T) {
	for _, suite := range supportedTestCiphers {
		t.Run(string(suite), func(t *testing.T) { runTestAuthenticatedSessions(t, suite) })
	}
}

func runTestAuthenticatedSessions(t *testing.T, suite model.CipherSuite) {
	a, b := configs(t)
	a.Cipher, b.Cipher = suite, suite
	as, bs := establish(t, a, b)
	payload := []byte("overlay packet")
	encrypted, err := as.Seal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(encrypted, payload) {
		t.Fatal("plaintext exposed")
	}
	plaintext, err := bs.Open(encrypted)
	if err != nil || !bytes.Equal(plaintext, payload) {
		t.Fatal("decrypt", err)
	}
	reverse, err := bs.Seal(payload)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(reverse, encrypted) {
		t.Fatal("directional keys were reused")
	}
	if _, err := as.Open(reverse); err != nil {
		t.Fatal(err)
	}
	freshA, freshB := establish(t, a, b)
	if freshA.ID() == as.ID() {
		t.Fatal("reused session binding")
	}
	if _, err := freshB.Open(encrypted); err == nil {
		t.Fatal("cross-session packet accepted")
	}
	if _, err := as.Open(encrypted); err == nil {
		t.Fatal("reflected packet accepted")
	}
}

func TestHandshakeHidesIDsAndKeysOnWire(t *testing.T) {
	a, b := configs(t)
	initiator, err := NewHandshake(a)
	if err != nil {
		t.Fatal(err)
	}
	msg1, _, err := initiator.Write()
	if err != nil {
		t.Fatal(err)
	}
	msg2, _, err := RespondHandshake(b.Identity, msg1, nil, func(ClientHello) (Config, error) { return b, nil })
	if err != nil {
		t.Fatal(err)
	}
	wire := append(append([]byte{}, msg1...), msg2...)
	aPubX, _ := Ed25519PublicToX25519(a.Identity.Public().(ed25519.PublicKey))
	bPubX, _ := Ed25519PublicToX25519(b.Identity.Public().(ed25519.PublicKey))
	for _, id := range []model.ID{a.Network, a.Edge, a.Local, a.Peer} {
		rawID, _ := hex.DecodeString(string(id))
		if bytes.Contains(wire, rawID) || bytes.Contains(wire, []byte(id)) {
			t.Fatalf("wire bytes leaked ID %s", id)
		}
	}
	for _, keyBytes := range [][]byte{
		a.Identity.Public().(ed25519.PublicKey),
		b.Identity.Public().(ed25519.PublicKey),
		aPubX[:],
		bPubX[:],
	} {
		if bytes.Contains(wire, keyBytes) {
			t.Fatal("wire bytes leaked static public key")
		}
	}
}

func TestHandshakeBindsIdentityTopologyTransportAndTimestamp(t *testing.T) {
	for _, kind := range []string{"wrong_responder_key", "wrong_initiator_key", "network", "edge", "node", "transport"} {
		t.Run(kind, func(t *testing.T) {
			a, b := configs(t)
			otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
			switch kind {
			case "wrong_responder_key":
				a.PeerIdentity = otherPub
			case "wrong_initiator_key":
				b.PeerIdentity = otherPub
			case "network":
				b.Network = testutil.ID(99)
			case "edge":
				b.Edge = testutil.ID(99)
			case "node":
				b.Peer = testutil.ID(99)
			case "transport":
				b.Transport = model.TCP
			}
			initiator, err := NewHandshake(a)
			if err != nil {
				t.Fatal(err)
			}
			msg1, _, err := initiator.Write()
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := RespondHandshake(b.Identity, msg1, nil, func(ClientHello) (Config, error) { return b, nil }); err == nil {
				t.Fatalf("%s accepted by responder", kind)
			}
		})
	}

	// Replay, out-of-order concurrent multi-path acceptance, and stale timestamp rejection.
	a, b := configs(t)
	replay := &ReplayFilter{}
	baseTS := HandshakeReorderWindow * 20
	a.Timestamp = baseTS
	init1, _ := NewHandshake(a)
	msg1, _, _ := init1.Write()
	if _, _, err := RespondHandshake(b.Identity, msg1, replay, func(ClientHello) (Config, error) { return b, nil }); err != nil {
		t.Fatalf("initial handshake rejected: %v", err)
	}
	// Exact replay of Message 1 is always rejected.
	if _, _, err := RespondHandshake(b.Identity, msg1, replay, func(ClientHello) (Config, error) { return b, nil }); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed msg1 err=%v, want ErrReplay", err)
	}
	// Concurrent handshake with fresh ephemeral within HandshakeReorderWindow succeeds once, then rejects replay.
	a.Timestamp = baseTS - HandshakeReorderWindow/500
	reordered, _ := NewHandshake(a)
	reorderedMsg, _, _ := reordered.Write()
	if _, _, err := RespondHandshake(b.Identity, reorderedMsg, replay, func(ClientHello) (Config, error) { return b, nil }); err != nil {
		t.Fatalf("out-of-order concurrent handshake rejected: %v", err)
	}
	if _, _, err := RespondHandshake(b.Identity, reorderedMsg, replay, func(ClientHello) (Config, error) { return b, nil }); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed out-of-order msg err=%v, want ErrReplay", err)
	}
	// Fresh ephemeral outside HandshakeReorderWindow is rejected.
	for _, ts := range []uint64{baseTS - HandshakeReorderWindow, baseTS - HandshakeReorderWindow - 1, 1} {
		a.Timestamp = ts
		older, _ := NewHandshake(a)
		olderMsg, _, _ := older.Write()
		if _, _, err := RespondHandshake(b.Identity, olderMsg, replay, func(ClientHello) (Config, error) { return b, nil }); !errors.Is(err, ErrReplay) {
			t.Fatalf("stale timestamp %d err=%v, want ErrReplay", ts, err)
		}
	}
	// Newer timestamp succeeds.
	a.Timestamp = baseTS + 1
	newer, _ := NewHandshake(a)
	newerMsg, _, _ := newer.Write()
	if _, _, err := RespondHandshake(b.Identity, newerMsg, replay, func(ClientHello) (Config, error) { return b, nil }); err != nil {
		t.Fatalf("newer timestamp rejected: %v", err)
	}
}

func TestReplayWindowAndForgery(t *testing.T) {
	a, b := configs(t)
	as, bs := establish(t, a, b)
	frames := make([][]byte, ReplayWindow+3)
	for i := range frames {
		var err error
		frames[i], err = as.Seal([]byte{byte(i)})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, i := range []int{10, 0, 5} {
		if _, err := bs.Open(frames[i]); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := bs.Open(frames[5]); !errors.Is(err, ErrReplay) {
		t.Fatal("duplicate accepted")
	}
	forged := bytes.Clone(frames[11])
	binary.BigEndian.PutUint32(forged, uint32(MaxMessages-1))
	if _, err := bs.Open(forged); err == nil {
		t.Fatal("forged nonce accepted")
	}
	if _, err := bs.Open(frames[11]); err != nil {
		t.Fatal("forgery advanced window", err)
	}
	tampered := bytes.Clone(frames[12])
	tampered[len(tampered)-1] ^= 1
	if _, err := bs.Open(tampered); err == nil {
		t.Fatal("tampered ciphertext accepted")
	}
	if _, err := bs.Open(frames[12]); err != nil {
		t.Fatal("bad authentication consumed nonce", err)
	}
	if _, err := bs.Open(frames[len(frames)-1]); err != nil {
		t.Fatal(err)
	}
	if _, err := bs.Open(frames[1]); !errors.Is(err, ErrReplay) {
		t.Fatal("old packet accepted")
	}
	if as.RenewalDue(time.Hour) {
		t.Fatal("fresh session reported RenewalDue")
	}
	as.sequence = RenewMessages
	if !as.RenewalDue(time.Hour) {
		t.Fatal("session at RenewMessages did not report RenewalDue")
	}
}

var supportedTestKeyExchanges = []model.KeyExchange{
	model.KEXX25519,
	model.KEXX25519MLKEM768,
	model.KEXX25519MLKEM1024,
	model.KEXMLKEM768,
	model.KEXMLKEM1024,
}

func TestAllKeyExchangesStatefulAndStateless(t *testing.T) {
	wantSizes := map[model.KeyExchange][2]int{
		model.KEXX25519:           {171, 48},
		model.KEXX25519MLKEM768:  {1356, 1136},
		model.KEXX25519MLKEM1024: {1740, 1616},
		model.KEXMLKEM768:         {1356, 1136},
		model.KEXMLKEM1024:        {1740, 1616},
	}
	for _, kex := range supportedTestKeyExchanges {
		for _, suite := range supportedTestCiphers {
			t.Run(string(kex)+"/"+string(suite), func(t *testing.T) {
				a, b := configs(t)
				a.KeyExchange, b.KeyExchange = kex, kex
				a.Cipher, b.Cipher = suite, suite

				// Stateful responder path.
				as, bs := establish(t, a, b)
				msg, err := as.Seal([]byte("stateful packet"))
				if err != nil {
					t.Fatal(err)
				}
				got, err := bs.Open(msg)
				if err != nil || !bytes.Equal(got, []byte("stateful packet")) {
					t.Fatalf("stateful open: %v %q", err, got)
				}

				// Substream cipher directional check.
				subA, err := as.NewSubstreamCipher(7)
				if err != nil {
					t.Fatal(err)
				}
				subB, err := bs.NewSubstreamCipher(7)
				if err != nil {
					t.Fatal(err)
				}
				recBuf := make([]byte, 0, 128)
				sealedRec, err := subA.SealRecordInPlace(recBuf, 0x11, []byte("substream body"))
				if err != nil {
					t.Fatal(err)
				}
				kind, body, err := subB.OpenInPlace(bytes.Clone(sealedRec[4:]))
				if err != nil || kind != 0x11 || !bytes.Equal(body, []byte("substream body")) {
					t.Fatalf("substream open: err=%v kind=%x body=%q", err, kind, body)
				}

				// Stateless RespondHandshake path + wire size & confidentiality check.
				initH, err := NewHandshake(a)
				if err != nil {
					t.Fatal(err)
				}
				msg1, _, err := initH.Write()
				if err != nil {
					t.Fatal(err)
				}
				var seenHello ClientHello
				msg2, respSess, err := RespondHandshake(b.Identity, msg1, nil, func(hello ClientHello) (Config, error) {
					seenHello = hello
					return b, nil
				})
				if err != nil {
					t.Fatalf("RespondHandshake: %v", err)
				}
				if seenHello.KeyExchange != kex {
					t.Fatalf("decoded ClientHello.KeyExchange = %q, want %q", seenHello.KeyExchange, kex)
				}
				sizes := wantSizes[kex]
				if len(msg1) != sizes[0] || len(msg2) != sizes[1] {
					t.Fatalf("wire sizes = (%d, %d), want (%d, %d)", len(msg1), len(msg2), sizes[0], sizes[1])
				}
				if len(msg1) > MaxHandshake || len(msg2) > MaxHandshake {
					t.Fatalf("handshake message exceeds MaxHandshake=%d", MaxHandshake)
				}
				initSess, err := initH.Read(msg2)
				if err != nil {
					t.Fatalf("initiator Read: %v", err)
				}
				if initSess.ID() != respSess.ID() {
					t.Fatal("session ID mismatch")
				}
				replyPkt, err := respSess.Seal([]byte("stateless reply"))
				if err != nil {
					t.Fatal(err)
				}
				opened, err := initSess.Open(replyPkt)
				if err != nil || !bytes.Equal(opened, []byte("stateless reply")) {
					t.Fatalf("stateless open: %v %q", err, opened)
				}

				wire := append(append([]byte{}, msg1...), msg2...)
				aPubX, _ := Ed25519PublicToX25519(a.Identity.Public().(ed25519.PublicKey))
				bPubX, _ := Ed25519PublicToX25519(b.Identity.Public().(ed25519.PublicKey))
				for _, id := range []model.ID{a.Network, a.Edge, a.Local, a.Peer} {
					rawID, _ := hex.DecodeString(string(id))
					if bytes.Contains(wire, rawID) || bytes.Contains(wire, []byte(id)) {
						t.Fatalf("wire leaked ID %s", id)
					}
				}
				for _, kb := range [][]byte{a.Identity.Public().(ed25519.PublicKey), b.Identity.Public().(ed25519.PublicKey), aPubX[:], bPubX[:]} {
					if bytes.Contains(wire, kb) {
						t.Fatal("wire leaked static key")
					}
				}
			})
		}
	}
}

func TestKeyExchangeDefaultInteroperability(t *testing.T) {
	a, b := configs(t)
	a.KeyExchange = ""
	b.KeyExchange = model.KEXX25519
	establish(t, a, b)

	a.KeyExchange = model.KEXX25519
	b.KeyExchange = ""
	establish(t, a, b)
}

func TestKeyExchangeMismatchAndTampering(t *testing.T) {
	for _, left := range supportedTestKeyExchanges {
		for _, right := range supportedTestKeyExchanges {
			if left == right {
				continue
			}
			t.Run(string(left)+"->"+string(right), func(t *testing.T) {
				a, b := configs(t)
				a.KeyExchange, b.KeyExchange = left, right
				initH, err := NewHandshake(a)
				if err != nil {
					t.Fatal(err)
				}
				msg1, _, err := initH.Write()
				if err != nil {
					t.Fatal(err)
				}
				if _, _, err := RespondHandshake(b.Identity, msg1, nil, func(ClientHello) (Config, error) { return b, nil }); err == nil {
					t.Fatalf("RespondHandshake accepted mismatched key exchange %s vs %s", left, right)
				}
				respH, err := NewHandshake(b)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := respH.Read(msg1); err == nil {
					t.Fatalf("responder.Read accepted mismatched key exchange %s vs %s", left, right)
				}
			})
		}
	}

	// Tampering with msg1 or msg2 in PQ modes must fail authentication.
	for _, kex := range []model.KeyExchange{model.KEXX25519MLKEM768, model.KEXX25519MLKEM1024, model.KEXMLKEM768, model.KEXMLKEM1024} {
		t.Run("tamper/"+string(kex), func(t *testing.T) {
			a, b := configs(t)
			a.KeyExchange, b.KeyExchange = kex, kex
			initH, err := NewHandshake(a)
			if err != nil {
				t.Fatal(err)
			}
			msg1, _, err := initH.Write()
			if err != nil {
				t.Fatal(err)
			}
			badMsg1 := bytes.Clone(msg1)
			badMsg1[len(badMsg1)-20] ^= 0x80
			if _, _, err := RespondHandshake(b.Identity, badMsg1, nil, func(ClientHello) (Config, error) { return b, nil }); err == nil {
				t.Fatal("accepted tampered msg1")
			}
			msg2, _, err := RespondHandshake(b.Identity, msg1, nil, func(ClientHello) (Config, error) { return b, nil })
			if err != nil {
				t.Fatal(err)
			}
			badMsg2 := bytes.Clone(msg2)
			badMsg2[len(badMsg2)-20] ^= 0x80
			if _, err := initH.Read(badMsg2); err == nil {
				t.Fatal("accepted tampered msg2")
			}
		})
	}
}

func TestKeyExchangeDerivationSeparation(t *testing.T) {
	k1A, k2A := [32]byte{1}, [32]byte{2}
	k1B, k2B := [32]byte{9}, [32]byte{8}
	pqA := bytes.Repeat([]byte{0xAA}, 32)
	pqB := bytes.Repeat([]byte{0xBB}, 32)
	bindA := bytes.Repeat([]byte{0x11}, 32)
	bindB := bytes.Repeat([]byte{0x22}, 32)

	sealSample := func(kex model.KeyExchange, k1, k2 [32]byte, pq, bind []byte) ([]byte, [32]byte) {
		t.Helper()
		cs1 := noiseCipherStateForTest(t, k1)
		cs2 := noiseCipherStateForTest(t, k2)
		s, err := deriveSession(kex, model.ChaCha20Poly1305, true, cs1, cs2, pq, bind)
		if err != nil {
			t.Fatal(err)
		}
		pkt, err := s.Seal([]byte("probe"))
		if err != nil {
			t.Fatal(err)
		}
		return pkt, s.sendStreamRoot
	}

	// Hybrid modes MUST change keys when EITHER classical k1/k2 OR pqSecret changes.
	for _, kex := range []model.KeyExchange{model.KEXX25519MLKEM768, model.KEXX25519MLKEM1024} {
		basePkt, baseSub := sealSample(kex, k1A, k2A, pqA, bindA)
		diffClassPkt, diffClassSub := sealSample(kex, k1B, k2B, pqA, bindA)
		if bytes.Equal(basePkt, diffClassPkt) || baseSub == diffClassSub {
			t.Fatalf("%s did not mix classical Noise split keys", kex)
		}
		diffPQPkt, diffPQSub := sealSample(kex, k1A, k2A, pqB, bindA)
		if bytes.Equal(basePkt, diffPQPkt) || baseSub == diffPQSub {
			t.Fatalf("%s did not mix ML-KEM shared secret", kex)
		}
		diffBindPkt, diffBindSub := sealSample(kex, k1A, k2A, pqA, bindB)
		if bytes.Equal(basePkt, diffBindPkt) || baseSub == diffBindSub {
			t.Fatalf("%s did not bind handshake transcript", kex)
		}
	}

	// Pure ML-KEM modes MUST NOT depend on classical k1/k2, and MUST depend on pqSecret & binding.
	for _, kex := range []model.KeyExchange{model.KEXMLKEM768, model.KEXMLKEM1024} {
		basePkt, baseSub := sealSample(kex, k1A, k2A, pqA, bindA)
		diffClassPkt, diffClassSub := sealSample(kex, k1B, k2B, pqA, bindA)
		if !bytes.Equal(basePkt, diffClassPkt) || baseSub != diffClassSub {
			t.Fatalf("%s unexpectedly mixed classical X25519 keys into pure ML-KEM session key", kex)
		}
		diffPQPkt, diffPQSub := sealSample(kex, k1A, k2A, pqB, bindA)
		if bytes.Equal(basePkt, diffPQPkt) || baseSub == diffPQSub {
			t.Fatalf("%s did not depend on ML-KEM shared secret", kex)
		}
		diffBindPkt, diffBindSub := sealSample(kex, k1A, k2A, pqA, bindB)
		if bytes.Equal(basePkt, diffBindPkt) || baseSub == diffBindSub {
			t.Fatalf("%s did not bind handshake transcript", kex)
		}
	}
}

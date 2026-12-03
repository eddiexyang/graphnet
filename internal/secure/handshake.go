// Package secure authenticates configured peers and encrypts packet sessions.
package secure

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/edwards25519"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/flynn/noise"
)

const (
	MaxHandshake       = 2048
	handshakeVersionV2 = 2
	handshakeVersionV3 = 3
	helloPayloadSize   = 1 + 4*16 + 1 + 1 + 8 // version, 4 IDs, transport, cipher, timestamp
	helloV3HeaderSize  = helloPayloadSize + 1 // + key exchange
)

var (
	prologueBytes      = []byte("GraphNet/peer/v2")
	wireTransports     = []model.Transport{model.UDP, model.TCP, model.QUIC, model.WS, model.WSS}
	wireCiphers        = []model.CipherSuite{model.ChaCha20Poly1305, model.AES256GCM, model.AES128GCM, model.XChaCha20Poly1305}
	wireV3KeyExchanges = []model.KeyExchange{model.KEXX25519MLKEM768, model.KEXX25519MLKEM1024, model.KEXMLKEM768, model.KEXMLKEM1024}
	lastTimestamp      atomic.Uint64
)

type Config struct {
	Network      model.ID
	Edge         model.ID
	Local        model.ID
	Peer         model.ID
	Transport    model.Transport
	KeyExchange  model.KeyExchange
	Cipher       model.CipherSuite
	Identity     ed25519.PrivateKey
	PeerIdentity ed25519.PublicKey
	Initiator    bool
	// Timestamp overrides the monotonic clock when non-zero (used in tests).
	Timestamp uint64
	// Replay enforces strictly increasing initiator timestamps per peer static key.
	Replay *ReplayFilter
}

// ClientHello is the encrypted Message-1 payload decrypted by the responder.
type ClientHello struct {
	Network, Edge, Initiator, Responder model.ID
	Transport                           model.Transport
	KeyExchange                         model.KeyExchange
	Cipher                              model.CipherSuite
	Timestamp                           uint64
	PeerStatic                          [32]byte
}

const (
	// HandshakeReorderWindow allows concurrent multi-path handshakes from one
	// peer to arrive out of order without rejecting the slower path, while
	// bounding seen ephemeral public keys per peer.
	HandshakeReorderWindow = uint64(5 * time.Second)
	maxRecentEphemerals    = 64
)

type peerReplayState struct {
	highest uint64
	ring    [maxRecentEphemerals][32]byte
	next    int
	count   int
}

// ReplayFilter rejects replayed or stale initiator handshakes using a sliding
// timestamp floor combined with initiator ephemeral-key deduplication.
type ReplayFilter struct {
	mu    sync.Mutex
	peers map[[32]byte]*peerReplayState
}

func (r *ReplayFilter) Accept(peerStatic, ephemeral [32]byte, timestamp uint64) bool {
	if timestamp == 0 || ephemeral == ([32]byte{}) {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.peers == nil {
		r.peers = map[[32]byte]*peerReplayState{}
	}
	st := r.peers[peerStatic]
	if st == nil {
		st = &peerReplayState{}
		r.peers[peerStatic] = st
	}
	for i := 0; i < st.count; i++ {
		if st.ring[i] == ephemeral {
			return false
		}
	}
	if st.highest > HandshakeReorderWindow && timestamp <= st.highest-HandshakeReorderWindow {
		return false
	}
	st.ring[st.next] = ephemeral
	st.next = (st.next + 1) % maxRecentEphemerals
	if st.count < maxRecentEphemerals {
		st.count++
	}
	if timestamp > st.highest {
		st.highest = timestamp
	}
	return true
}

// Prune removes state for peer static keys no longer present in keep.
func (r *ReplayFilter) Prune(keep map[[32]byte]bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.peers {
		if !keep[k] {
			delete(r.peers, k)
		}
	}
}

// Ed25519PublicToX25519 converts an Ed25519 public key (Edwards form) to its
// birationally equivalent Curve25519 Montgomery u-coordinate, rejecting
// torsion/small-order points.
func Ed25519PublicToX25519(pub ed25519.PublicKey) ([32]byte, error) {
	var out [32]byte
	if len(pub) != ed25519.PublicKeySize {
		return out, errors.New("invalid Ed25519 public key length")
	}
	pt, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return out, errors.New("invalid Ed25519 curve point")
	}
	if new(edwards25519.Point).MultByCofactor(pt).Equal(edwards25519.NewIdentityPoint()) == 1 {
		return out, errors.New("low-order Ed25519 public key")
	}
	copy(out[:], pt.BytesMontgomery())
	return out, nil
}

// Ed25519PrivateToX25519 derives the clamped X25519 static keypair matching
// priv's Ed25519 identity.
func Ed25519PrivateToX25519(priv ed25519.PrivateKey) (privX, pubX [32]byte, err error) {
	if len(priv) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(priv.Seed()), priv) {
		return privX, pubX, errors.New("invalid private identity")
	}
	pubX, err = Ed25519PublicToX25519(priv.Public().(ed25519.PublicKey))
	if err != nil {
		return privX, pubX, err
	}
	digest := sha512.Sum512(priv.Seed())
	copy(privX[:], digest[:32])
	privX[0] &= 248
	privX[31] &= 127
	privX[31] |= 64
	return privX, pubX, nil
}

func nextHandshakeTimestamp() uint64 {
	for {
		prev := lastTimestamp.Load()
		now := uint64(max(int64(1), time.Now().UnixNano()))
		next := max(now, prev+1)
		if lastTimestamp.CompareAndSwap(prev, next) {
			return next
		}
	}
}

func generateKEM(kex model.KeyExchange) (decap func([]byte) ([]byte, error), encapPub []byte, err error) {
	switch kex.Effective() {
	case model.KEXX25519:
		return nil, nil, nil
	case model.KEXX25519MLKEM768, model.KEXMLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return dk.Decapsulate, dk.EncapsulationKey().Bytes(), nil
	case model.KEXX25519MLKEM1024, model.KEXMLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.Decapsulate, dk.EncapsulationKey().Bytes(), nil
	default:
		return nil, nil, errors.New("unsupported handshake key exchange")
	}
}

func parseEncapKey(kex model.KeyExchange, raw []byte) (func() ([]byte, []byte), error) {
	switch kex {
	case model.KEXX25519MLKEM768, model.KEXMLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(raw)
		if err != nil {
			return nil, err
		}
		return ek.Encapsulate, nil
	case model.KEXX25519MLKEM1024, model.KEXMLKEM1024:
		ek, err := mlkem.NewEncapsulationKey1024(raw)
		if err != nil {
			return nil, err
		}
		return ek.Encapsulate, nil
	default:
		return nil, errors.New("unsupported ML-KEM parameter set")
	}
}

func encodeClientHello(cfg Config, ts uint64, encapPub []byte) ([]byte, error) {
	var out [helloPayloadSize]byte
	out[0] = handshakeVersionV2
	for i, id := range []model.ID{cfg.Network, cfg.Edge, cfg.Local, cfg.Peer} {
		if err := id.Validate(); err != nil {
			return nil, err
		}
		if _, err := hex.Decode(out[1+i*16:17+i*16], []byte(id)); err != nil {
			return nil, err
		}
	}
	tIdx := -1
	for i, t := range wireTransports {
		if cfg.Transport == t {
			tIdx = i
			break
		}
	}
	cIdx := -1
	for i, c := range wireCiphers {
		if cfg.Cipher == c {
			cIdx = i
			break
		}
	}
	if tIdx < 0 || cIdx < 0 {
		return nil, errors.New("invalid handshake transport or cipher")
	}
	out[65] = byte(tIdx)
	out[66] = byte(cIdx)
	binary.BigEndian.PutUint64(out[67:75], ts)

	kex := cfg.KeyExchange.Effective()
	if kex == model.KEXX25519 {
		if len(encapPub) != 0 {
			return nil, errors.New("unexpected ML-KEM encapsulation key")
		}
		return out[:], nil
	}
	kIdx := -1
	for i, candidate := range wireV3KeyExchanges {
		if kex == candidate {
			kIdx = i
			break
		}
	}
	if kIdx < 0 || len(encapPub) == 0 {
		return nil, errors.New("invalid handshake key exchange")
	}
	buf := make([]byte, helloV3HeaderSize+len(encapPub))
	copy(buf, out[:])
	buf[0] = handshakeVersionV3
	buf[helloPayloadSize] = byte(kIdx)
	copy(buf[helloV3HeaderSize:], encapPub)
	return buf, nil
}

func decodeClientHello(raw []byte, peerStatic []byte) (ClientHello, func() ([]byte, []byte), error) {
	var h ClientHello
	if len(raw) < helloPayloadSize || len(peerStatic) != 32 {
		return h, nil, errors.New("invalid encrypted peer hello")
	}
	var encap func() ([]byte, []byte)
	switch raw[0] {
	case handshakeVersionV2:
		if len(raw) != helloPayloadSize {
			return h, nil, errors.New("invalid v2 peer hello length")
		}
		h.KeyExchange = model.KEXX25519
	case handshakeVersionV3:
		if len(raw) <= helloV3HeaderSize || int(raw[helloPayloadSize]) >= len(wireV3KeyExchanges) {
			return h, nil, errors.New("unsupported peer key exchange")
		}
		h.KeyExchange = wireV3KeyExchanges[raw[helloPayloadSize]]
		var err error
		encap, err = parseEncapKey(h.KeyExchange, raw[helloV3HeaderSize:])
		if err != nil {
			return h, nil, err
		}
	default:
		return h, nil, errors.New("unsupported peer handshake version")
	}
	if int(raw[65]) >= len(wireTransports) || int(raw[66]) >= len(wireCiphers) {
		return h, nil, errors.New("unsupported peer transport or cipher")
	}
	for i, dst := range []*model.ID{&h.Network, &h.Edge, &h.Initiator, &h.Responder} {
		*dst = model.ID(hex.EncodeToString(raw[1+i*16 : 17+i*16]))
		if err := dst.Validate(); err != nil {
			return ClientHello{}, nil, err
		}
	}
	h.Transport = wireTransports[raw[65]]
	h.Cipher = wireCiphers[raw[66]]
	h.Timestamp = binary.BigEndian.Uint64(raw[67:75])
	if h.Timestamp == 0 {
		return ClientHello{}, nil, errors.New("zero handshake timestamp")
	}
	copy(h.PeerStatic[:], peerStatic)
	return h, encap, nil
}

func validatePolicyConfig(cfg Config) error {
	for _, id := range []model.ID{cfg.Network, cfg.Edge, cfg.Local, cfg.Peer} {
		if err := id.Validate(); err != nil {
			return err
		}
	}
	if cfg.Local == cfg.Peer || !cfg.Transport.Valid() || !cfg.KeyExchange.Valid() || !cfg.Cipher.Valid() {
		return errors.New("invalid peer handshake policy")
	}
	return nil
}

func deriveSession(kex model.KeyExchange, suite model.CipherSuite, initiator bool, first, second *noise.CipherState, pqSecret, binding []byte) (*Session, error) {
	if first == nil || second == nil {
		return nil, errors.New("incomplete Noise split")
	}
	k1, k2 := first.UnsafeKey(), second.UnsafeKey()
	var ikm1, ikm2 []byte
	var domain string
	switch kex.Effective() {
	case model.KEXX25519:
		if len(pqSecret) != 0 {
			return nil, errors.New("unexpected ML-KEM secret for x25519")
		}
		ikm1, ikm2 = k1[:], k2[:]
		domain = "GraphNet/peer/v2/"
	case model.KEXX25519MLKEM768, model.KEXX25519MLKEM1024:
		if len(pqSecret) != mlkem.SharedKeySize {
			return nil, errors.New("invalid ML-KEM shared secret length")
		}
		var mix1, mix2 [32 + mlkem.SharedKeySize]byte
		copy(mix1[:32], k1[:])
		copy(mix1[32:], pqSecret)
		copy(mix2[:32], k2[:])
		copy(mix2[32:], pqSecret)
		defer func() {
			clear(mix1[:])
			clear(mix2[:])
		}()
		ikm1, ikm2 = mix1[:], mix2[:]
		domain = "GraphNet/peer/v3/" + string(kex.Effective()) + "/"
	case model.KEXMLKEM768, model.KEXMLKEM1024:
		if len(pqSecret) != mlkem.SharedKeySize {
			return nil, errors.New("invalid ML-KEM shared secret length")
		}
		ikm1, ikm2 = pqSecret, pqSecret
		domain = "GraphNet/peer/v3/" + string(kex.Effective()) + "/"
	default:
		return nil, errors.New("unsupported key exchange")
	}
	raw1, err := hkdf.Key(sha256.New, ikm1, binding, domain+"i2r/"+string(suite), 32)
	if err != nil {
		return nil, err
	}
	raw2, err := hkdf.Key(sha256.New, ikm2, binding, domain+"r2i/"+string(suite), 32)
	if err != nil {
		return nil, err
	}
	sub1, err := hkdf.Key(sha256.New, ikm1, binding, domain+"qstream-i2r/"+string(suite), 32)
	if err != nil {
		return nil, err
	}
	sub2, err := hkdf.Key(sha256.New, ikm2, binding, domain+"qstream-r2i/"+string(suite), 32)
	if err != nil {
		return nil, err
	}
	var dk1, dk2, sr1, sr2 [32]byte
	copy(dk1[:], raw1)
	copy(dk2[:], raw2)
	copy(sr1[:], sub1)
	copy(sr2[:], sub2)
	fn := cipherFunction(suite)
	c1, c2 := fn.Cipher(dk1), fn.Cipher(dk2)
	send, recv := c1, c2
	sendSub, recvSub := sr1, sr2
	if !initiator {
		send, recv = c2, c1
		sendSub, recvSub = sr2, sr1
	}
	ownedBinding := bytes.Clone(binding)
	s := newSession(hex.EncodeToString(ownedBinding), ownedBinding, send, recv)
	s.suite = suite
	s.sendStreamRoot = sendSub
	s.recvStreamRoot = recvSub
	s.hasStreamRoots = true
	return s, nil
}

type Handshake struct {
	state     *noise.HandshakeState
	config    Config
	localPubX [32]byte
	decap     func([]byte) ([]byte, error)
	encap     func() ([]byte, []byte)
	failed    bool
	finished  bool
}

// NewHandshake initializes a 1-RTT Noise IK handshake using ChaChaPoly and
// X25519 static keys converted from the nodes' Ed25519 identities.
func NewHandshake(config Config) (*Handshake, error) {
	if err := validatePolicyConfig(config); err != nil {
		return nil, err
	}
	privX, pubX, err := Ed25519PrivateToX25519(config.Identity)
	if err != nil {
		return nil, err
	}
	nc := noise.Config{
		CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
		Pattern:       noise.HandshakeIK,
		Initiator:     config.Initiator,
		Prologue:      prologueBytes,
		StaticKeypair: noise.DHKey{Private: privX[:], Public: pubX[:]},
	}
	if config.Initiator {
		peerX, err := Ed25519PublicToX25519(config.PeerIdentity)
		if err != nil {
			return nil, err
		}
		if subtle.ConstantTimeCompare(pubX[:], peerX[:]) == 1 {
			return nil, errors.New("self peer identity")
		}
		nc.PeerStatic = peerX[:]
	} else if len(config.PeerIdentity) != ed25519.PublicKeySize {
		return nil, errors.New("invalid peer identity")
	}
	state, err := noise.NewHandshakeState(nc)
	if err != nil {
		return nil, err
	}
	config.PeerIdentity = bytes.Clone(config.PeerIdentity)
	config.Identity = nil
	return &Handshake{state: state, config: config, localPubX: pubX}, nil
}

// RespondHandshake authenticates an incoming Noise IK Message 1, resolves peer
// policy from the decrypted ClientHello, enforces anti-replay, and returns
// Message 2 along with the derived data Session.
func RespondHandshake(identity ed25519.PrivateKey, msg1 []byte, replay *ReplayFilter, authorize func(ClientHello) (Config, error)) ([]byte, *Session, error) {
	if len(msg1) == 0 || len(msg1) > MaxHandshake {
		return nil, nil, errors.New("invalid handshake message length")
	}
	privX, pubX, err := Ed25519PrivateToX25519(identity)
	if err != nil {
		return nil, nil, err
	}
	state, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s),
		Pattern:       noise.HandshakeIK,
		Initiator:     false,
		Prologue:      prologueBytes,
		StaticKeypair: noise.DHKey{Private: privX[:], Public: pubX[:]},
	})
	if err != nil {
		return nil, nil, err
	}
	payload, _, _, err := state.ReadMessage(nil, msg1)
	if err != nil {
		return nil, nil, err
	}
	hello, encap, err := decodeClientHello(payload, state.PeerStatic())
	if err != nil {
		return nil, nil, err
	}
	cfg, err := authorize(hello)
	if err != nil {
		return nil, nil, err
	}
	if err := verifyResponderPolicy(cfg, hello, pubX); err != nil {
		return nil, nil, err
	}
	effectiveReplay := replay
	if effectiveReplay == nil {
		effectiveReplay = cfg.Replay
	}
	if effectiveReplay != nil && !effectiveReplay.Accept(hello.PeerStatic, [32]byte(msg1[:32]), hello.Timestamp) {
		return nil, nil, ErrReplay
	}
	var pqSecret, replyPayload []byte
	if encap != nil {
		pqSecret, replyPayload = encap()
		defer clear(pqSecret)
	}
	msg2, first, second, err := state.WriteMessage(nil, replyPayload)
	if err != nil {
		return nil, nil, err
	}
	session, err := deriveSession(cfg.KeyExchange, cfg.Cipher, false, first, second, pqSecret, state.ChannelBinding())
	if err != nil {
		return nil, nil, err
	}
	return msg2, session, nil
}

func verifyResponderPolicy(cfg Config, hello ClientHello, localPubX [32]byte) error {
	if err := validatePolicyConfig(cfg); err != nil {
		return err
	}
	peerX, err := Ed25519PublicToX25519(cfg.PeerIdentity)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(peerX[:], hello.PeerStatic[:]) != 1 || subtle.ConstantTimeCompare(localPubX[:], peerX[:]) == 1 {
		return errors.New("peer identity authentication failed")
	}
	if cfg.Network != hello.Network || cfg.Edge != hello.Edge || cfg.Local != hello.Responder || cfg.Peer != hello.Initiator || cfg.Transport != hello.Transport || cfg.KeyExchange.Effective() != hello.KeyExchange.Effective() || cfg.Cipher != hello.Cipher {
		return errors.New("peer handshake policy mismatch")
	}
	return nil
}

func (h *Handshake) Write() ([]byte, *Session, error) {
	if h.failed || h.finished {
		return nil, nil, errors.New("handshake is no longer active")
	}
	if h.config.Initiator {
		if h.state.MessageIndex() != 0 {
			h.failed = true
			return nil, nil, errors.New("unexpected initiator write step")
		}
		decap, encapPub, err := generateKEM(h.config.KeyExchange)
		if err != nil {
			h.failed = true
			return nil, nil, err
		}
		ts := h.config.Timestamp
		if ts == 0 {
			ts = nextHandshakeTimestamp()
		}
		payload, err := encodeClientHello(h.config, ts, encapPub)
		if err != nil {
			h.failed = true
			return nil, nil, err
		}
		msg1, _, _, err := h.state.WriteMessage(nil, payload)
		if err != nil {
			h.failed = true
			return nil, nil, err
		}
		h.decap = decap
		return msg1, nil, nil
	}
	if h.state.MessageIndex() != 1 {
		h.failed = true
		return nil, nil, errors.New("unexpected responder write step")
	}
	var pqSecret, replyPayload []byte
	if h.encap != nil {
		pqSecret, replyPayload = h.encap()
		h.encap = nil
		defer clear(pqSecret)
	}
	msg2, first, second, err := h.state.WriteMessage(nil, replyPayload)
	if err != nil {
		h.failed = true
		return nil, nil, err
	}
	h.finished = true
	session, err := deriveSession(h.config.KeyExchange, h.config.Cipher, false, first, second, pqSecret, h.state.ChannelBinding())
	if err != nil {
		h.failed = true
		return nil, nil, err
	}
	return msg2, session, nil
}

func (h *Handshake) Read(message []byte) (*Session, error) {
	if h.failed || h.finished {
		return nil, errors.New("handshake is no longer active")
	}
	if len(message) == 0 || len(message) > MaxHandshake {
		h.failed = true
		return nil, errors.New("invalid handshake message length")
	}
	if h.config.Initiator {
		if h.state.MessageIndex() != 1 {
			h.failed = true
			return nil, errors.New("unexpected initiator read step")
		}
		payload, first, second, err := h.state.ReadMessage(nil, message)
		if err != nil {
			h.failed = true
			return nil, err
		}
		var pqSecret []byte
		if h.decap == nil {
			if len(payload) != 0 {
				h.failed = true
				return nil, errors.New("unexpected handshake reply payload")
			}
		} else {
			decap := h.decap
			h.decap = nil
			pqSecret, err = decap(payload)
			if err != nil {
				h.failed = true
				return nil, err
			}
			defer clear(pqSecret)
		}
		h.finished = true
		session, err := deriveSession(h.config.KeyExchange, h.config.Cipher, true, first, second, pqSecret, h.state.ChannelBinding())
		if err != nil {
			h.failed = true
			return nil, err
		}
		return session, nil
	}
	if h.state.MessageIndex() != 0 {
		h.failed = true
		return nil, errors.New("unexpected responder read step")
	}
	payload, _, _, err := h.state.ReadMessage(nil, message)
	if err != nil {
		h.failed = true
		return nil, err
	}
	hello, encap, err := decodeClientHello(payload, h.state.PeerStatic())
	if err != nil {
		h.failed = true
		return nil, err
	}
	if err := verifyResponderPolicy(h.config, hello, h.localPubX); err != nil {
		h.failed = true
		return nil, err
	}
	if h.config.Replay != nil && !h.config.Replay.Accept(hello.PeerStatic, [32]byte(message[:32]), hello.Timestamp) {
		h.failed = true
		return nil, ErrReplay
	}
	h.encap = encap
	return nil, nil
}

package noisev2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"sync/atomic"
	"time"

	flynn "github.com/flynn/noise"
)

const (
	MaxHandshake       = 2048
	handshakeVersionV2 = 2
	handshakeVersionV3 = 3
	helloPayloadSize   = 1 + 4*16 + 1 + 1 + 8 // version, 4 IDs, transport, cipher, timestamp
	helloV3HeaderSize  = helloPayloadSize + 1 // + key exchange
)

var (
	prologueBytes = []byte("GraphNet/peer/v2")
	wireCarriers  = []Carrier{UDP, TCP, QUIC, WS, WSS}
	wireSuites    = []Suite{ChaChaPoly, AES256GCM, AES128GCM, XChaChaPoly}
	wireV3KEXs    = []KEX{X25519MLKEM768, X25519MLKEM1024, MLKEM768, MLKEM1024}
	lastTimestamp atomic.Uint64
	errZeroID     = errors.New("zero ID is reserved")
)

// Config is one side's handshake policy. IDs are the 16 bytes the hello
// carries; zero is reserved.
type Config struct {
	Network      [16]byte
	Edge         [16]byte
	Local        [16]byte
	Peer         [16]byte
	Carrier      Carrier
	KEX          KEX
	Suite        Suite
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
	Network, Edge, Initiator, Responder [16]byte
	Carrier                             Carrier
	KEX                                 KEX
	Suite                               Suite
	Timestamp                           uint64
	PeerStatic                          [32]byte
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

func generateKEM(kex KEX) (decap func([]byte) ([]byte, error), encapPub []byte, err error) {
	switch kex {
	case X25519:
		return nil, nil, nil
	case X25519MLKEM768, MLKEM768:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return dk.Decapsulate, dk.EncapsulationKey().Bytes(), nil
	case X25519MLKEM1024, MLKEM1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.Decapsulate, dk.EncapsulationKey().Bytes(), nil
	default:
		return nil, nil, errors.New("unsupported handshake key exchange")
	}
}

func parseEncapKey(kex KEX, raw []byte) (func() ([]byte, []byte), error) {
	switch kex {
	case X25519MLKEM768, MLKEM768:
		ek, err := mlkem.NewEncapsulationKey768(raw)
		if err != nil {
			return nil, err
		}
		return ek.Encapsulate, nil
	case X25519MLKEM1024, MLKEM1024:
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
	for i, id := range [][16]byte{cfg.Network, cfg.Edge, cfg.Local, cfg.Peer} {
		if id == [16]byte{} {
			return nil, errZeroID
		}
		copy(out[1+i*16:17+i*16], id[:])
	}
	tIdx := -1
	for i, t := range wireCarriers {
		if cfg.Carrier == t {
			tIdx = i
			break
		}
	}
	cIdx := -1
	for i, c := range wireSuites {
		if cfg.Suite == c {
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

	kex := cfg.KEX
	if kex == X25519 {
		if len(encapPub) != 0 {
			return nil, errors.New("unexpected ML-KEM encapsulation key")
		}
		return out[:], nil
	}
	kIdx := -1
	for i, candidate := range wireV3KEXs {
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
		h.KEX = X25519
	case handshakeVersionV3:
		if len(raw) <= helloV3HeaderSize || int(raw[helloPayloadSize]) >= len(wireV3KEXs) {
			return h, nil, errors.New("unsupported peer key exchange")
		}
		h.KEX = wireV3KEXs[raw[helloPayloadSize]]
		var err error
		encap, err = parseEncapKey(h.KEX, raw[helloV3HeaderSize:])
		if err != nil {
			return h, nil, err
		}
	default:
		return h, nil, errors.New("unsupported peer handshake version")
	}
	if int(raw[65]) >= len(wireCarriers) || int(raw[66]) >= len(wireSuites) {
		return h, nil, errors.New("unsupported peer transport or cipher")
	}
	for i, dst := range []*[16]byte{&h.Network, &h.Edge, &h.Initiator, &h.Responder} {
		*dst = [16]byte(raw[1+i*16 : 17+i*16])
		if *dst == [16]byte{} {
			return ClientHello{}, nil, errZeroID
		}
	}
	h.Carrier = wireCarriers[raw[65]]
	h.Suite = wireSuites[raw[66]]
	h.Timestamp = binary.BigEndian.Uint64(raw[67:75])
	if h.Timestamp == 0 {
		return ClientHello{}, nil, errors.New("zero handshake timestamp")
	}
	copy(h.PeerStatic[:], peerStatic)
	return h, encap, nil
}

func validatePolicyConfig(cfg Config) error {
	for _, id := range [][16]byte{cfg.Network, cfg.Edge, cfg.Local, cfg.Peer} {
		if id == [16]byte{} {
			return errZeroID
		}
	}
	if cfg.Local == cfg.Peer || !cfg.Carrier.valid() || !cfg.KEX.valid() || !cfg.Suite.valid() {
		return errors.New("invalid peer handshake policy")
	}
	return nil
}

func deriveSession(kex KEX, suite Suite, initiator bool, first, second *flynn.CipherState, pqSecret, binding []byte) (*Session, error) {
	if first == nil || second == nil {
		return nil, errors.New("incomplete Noise split")
	}
	k1, k2 := first.UnsafeKey(), second.UnsafeKey()
	var ikm1, ikm2 []byte
	var domain string
	switch kex {
	case X25519:
		if len(pqSecret) != 0 {
			return nil, errors.New("unexpected ML-KEM secret for x25519")
		}
		ikm1, ikm2 = k1[:], k2[:]
		domain = "GraphNet/peer/v2/"
	case X25519MLKEM768, X25519MLKEM1024:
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
		domain = "GraphNet/peer/v3/" + string(kex) + "/"
	case MLKEM768, MLKEM1024:
		if len(pqSecret) != mlkem.SharedKeySize {
			return nil, errors.New("invalid ML-KEM shared secret length")
		}
		ikm1, ikm2 = pqSecret, pqSecret
		domain = "GraphNet/peer/v3/" + string(kex) + "/"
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
	state     *flynn.HandshakeState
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
	nc := flynn.Config{
		CipherSuite:   flynn.NewCipherSuite(flynn.DH25519, flynn.CipherChaChaPoly, flynn.HashBLAKE2s),
		Pattern:       flynn.HandshakeIK,
		Initiator:     config.Initiator,
		Prologue:      prologueBytes,
		StaticKeypair: flynn.DHKey{Private: privX[:], Public: pubX[:]},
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
	state, err := flynn.NewHandshakeState(nc)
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
	state, err := flynn.NewHandshakeState(flynn.Config{
		CipherSuite:   flynn.NewCipherSuite(flynn.DH25519, flynn.CipherChaChaPoly, flynn.HashBLAKE2s),
		Pattern:       flynn.HandshakeIK,
		Initiator:     false,
		Prologue:      prologueBytes,
		StaticKeypair: flynn.DHKey{Private: privX[:], Public: pubX[:]},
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
	session, err := deriveSession(cfg.KEX, cfg.Suite, false, first, second, pqSecret, state.ChannelBinding())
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
	if cfg.Network != hello.Network || cfg.Edge != hello.Edge || cfg.Local != hello.Responder || cfg.Peer != hello.Initiator || cfg.Carrier != hello.Carrier || cfg.KEX != hello.KEX || cfg.Suite != hello.Suite {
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
		decap, encapPub, err := generateKEM(h.config.KEX)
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
	session, err := deriveSession(h.config.KEX, h.config.Suite, false, first, second, pqSecret, h.state.ChannelBinding())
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
		session, err := deriveSession(h.config.KEX, h.config.Suite, true, first, second, pqSecret, h.state.ChannelBinding())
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

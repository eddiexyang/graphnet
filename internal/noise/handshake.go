package noise

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"sync/atomic"
	"time"
)

// Carrier names the carrier a handshake runs on; it enters the prologue, so a
// message replayed onto another carrier fails.
type Carrier uint8

const (
	UDP  Carrier = 0x01
	TCP  Carrier = 0x02
	WS   Carrier = 0x03
	QUIC Carrier = 0x04
)

const (
	version = 0x03
	// MaxMessage1 and MaxMessage2 bound the handshake messages: those of
	// ML-KEM-1024 with 1 KiB of carrier parameters.
	MaxMessage1 = 32 + 48 + 16 + p1Header + maxCarrierParameters + 1568 + TagSize
	MaxMessage2 = 32 + p2Header + maxCarrierParameters + 1568 + TagSize

	p1Header             = 1 + 1 + 4 + 8 + 2
	p2Header             = 1 + 4 + 2
	maxCarrierParameters = 1024
)

var (
	ErrHandshakeReplay = errors.New("replayed or stale handshake")
	errMalformed       = errors.New("malformed handshake message")
	lastStamp          atomic.Uint64
)

func prologue(c Carrier) []byte { return append([]byte("GraphNet peer v3\x00"), byte(c)) }

// Result is a finished handshake: the keys of both directions of the Link.
type Result struct {
	Suite         Suite
	KEX           KEX
	Send, Receive [32]byte
	// LinkID is the final handshake hash, h7.
	LinkID [32]byte
	// Peer is the peer's static X25519 key.
	Peer [32]byte
	// PeerIndex and PeerParameters are what the peer stated in its payload.
	PeerIndex      uint32
	PeerParameters []byte
	// ZeroRTT, at the responder, keys the data the initiator sent with
	// message 1 on QUIC; nil unless the exchange is x25519. See
	// Initiator.ZeroRTT.
	ZeroRTT []byte
}

// InitiatorConfig is what the dialing side knows before message 1.
type InitiatorConfig struct {
	Identity ed25519.PrivateKey
	Peer     ed25519.PublicKey
	Suite    Suite
	KEX      KEX
	Carrier  Carrier
	// Index is the initiator's receive index, stated in P1.
	Index uint32
	// Parameters are QUIC transport parameters, empty on other carriers.
	Parameters []byte
	// Timestamp overrides the clock when non-zero (tests).
	Timestamp uint64
}

// Initiator runs the initiator side: Message1, then ReadMessage2.
type Initiator struct {
	s       symmetricState
	cfg     InitiatorConfig
	local   *ecdh.PrivateKey
	e       *ecdh.PrivateKey
	decaps  func([]byte) ([]byte, error)
	peerX   [32]byte
	sent    bool
	zeroRTT []byte
}

func NewInitiator(cfg InitiatorConfig) (*Initiator, error) {
	if !cfg.Suite.Valid() || !cfg.KEX.Valid() || len(cfg.Parameters) > maxCarrierParameters {
		return nil, errors.New("invalid handshake configuration")
	}
	privX, pubX, err := Ed25519PrivateToX25519(cfg.Identity)
	if err != nil {
		return nil, err
	}
	peerX, err := Ed25519PublicToX25519(cfg.Peer)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare(pubX[:], peerX[:]) == 1 {
		return nil, errors.New("handshake with self")
	}
	local, err := ecdh.X25519().NewPrivateKey(privX[:])
	if err != nil {
		return nil, err
	}
	i := &Initiator{cfg: cfg, local: local, peerX: peerX}
	i.s.initialize(cfg.Suite, prologue(cfg.Carrier))
	i.s.mixHash(peerX[:])
	return i, nil
}

// Message1 returns e ‖ s ‖ P1, without the carrier's suite byte.
func (i *Initiator) Message1() ([]byte, error) {
	if i.sent {
		return nil, errors.New("message 1 already written")
	}
	i.sent = true
	var err error
	if i.e, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	remote, err := ecdh.X25519().NewPublicKey(i.peerX[:])
	if err != nil {
		return nil, err
	}
	ePub := i.e.PublicKey().Bytes()
	msg := append(make([]byte, 0, 32+48+p1Header+len(i.cfg.Parameters)+i.cfg.KEX.encapsulationKeySize()+2*TagSize), ePub...)
	i.s.mixHash(ePub)
	es, err := i.e.ECDH(remote)
	if err != nil {
		return nil, err
	}
	if err := i.s.mixKey(es); err != nil {
		return nil, err
	}
	msg = i.s.encryptAndHash(msg, i.local.PublicKey().Bytes())
	ss, err := i.local.ECDH(remote)
	if err != nil {
		return nil, err
	}
	if err := i.s.mixKey(ss); err != nil {
		return nil, err
	}
	ckSS := i.s.ck
	ek, decaps, err := i.cfg.KEX.generate()
	if err != nil {
		return nil, err
	}
	i.decaps = decaps
	ts := i.cfg.Timestamp
	if ts == 0 {
		ts = nextTimestamp()
	}
	msg = i.s.encryptAndHash(msg, appendP1(nil, i.cfg.KEX, i.cfg.Index, ts, i.cfg.Parameters, ek))
	i.zeroRTT = zeroRTTSecret(i.cfg.KEX, ckSS, i.s.h)
	return msg, nil
}

// ZeroRTT returns, once message 1 is written, the secret that keys data sent
// with it on QUIC, nil unless the exchange is x25519. That data depends on
// es and ss alone: it has no forward secrecy, no post-quantum protection,
// and may be replayed within message 1's replay window.
func (i *Initiator) ZeroRTT() []byte { return i.zeroRTT }

// zeroRTTSecret is HKDF(ck after ss, h5, "GraphNet v3 0rtt"), nil for any
// exchange but x25519: a post-quantum one keys nothing before message 2.
func zeroRTTSecret(kex KEX, ckSS, h5 [32]byte) []byte {
	if kex != X25519 {
		return nil
	}
	raw, _ := hkdf.Key(sha256.New, ckSS[:], h5[:], "GraphNet v3 0rtt", 32)
	return raw
}

// ReadMessage2 finishes the handshake with msg2, e ‖ P2. A failed attempt
// leaves the handshake as it was, so a message that arrives in parts can be
// read again once whole.
func (i *Initiator) ReadMessage2(msg2 []byte) (Result, error) {
	if !i.sent || i.e == nil || len(msg2) < 32+p2Header+TagSize || len(msg2) > MaxMessage2 {
		return Result{}, errMalformed
	}
	s := i.s
	re, err := ecdh.X25519().NewPublicKey(msg2[:32])
	if err != nil {
		return Result{}, err
	}
	s.mixHash(msg2[:32])
	ee, err := i.e.ECDH(re)
	if err != nil {
		return Result{}, err
	}
	if err := s.mixKey(ee); err != nil {
		return Result{}, err
	}
	se, err := i.local.ECDH(re)
	if err != nil {
		return Result{}, err
	}
	if err := s.mixKey(se); err != nil {
		return Result{}, err
	}
	payload, err := s.decryptAndHash(msg2[32:])
	if err != nil {
		return Result{}, err
	}
	index, parameters, ct, err := parseP2(payload, i.cfg.KEX)
	if err != nil {
		return Result{}, err
	}
	var pq []byte
	if i.decaps != nil {
		if pq, err = i.decaps(ct); err != nil {
			return Result{}, err
		}
		defer clear(pq)
	}
	r, err := s.result(i.cfg.KEX, true, pq)
	if err != nil {
		return Result{}, err
	}
	i.s = s
	r.Peer, r.PeerIndex, r.PeerParameters = i.peerX, index, parameters
	return r, nil
}

// Initiation is message 1 as the responder authorizes it.
type Initiation struct {
	// Peer is the initiator's static X25519 key.
	Peer       [32]byte
	KEX        KEX
	Index      uint32
	Timestamp  uint64
	Parameters []byte
}

// Response is what the responder states in P2.
type Response struct {
	Index      uint32
	Parameters []byte
}

// Respond reads msg1 under suite, which the carrier sent in clear, and
// returns msg2. authorize rejects an unknown peer or a key exchange no shared
// network allows; on any error nothing is to be sent back.
func Respond(identity ed25519.PrivateKey, suite Suite, carrier Carrier, msg1 []byte, replay *ReplayFilter, authorize func(Initiation) (Response, error)) ([]byte, Result, error) {
	if !suite.Valid() || len(msg1) < 32+48+p1Header+TagSize || len(msg1) > MaxMessage1 {
		return nil, Result{}, errMalformed
	}
	privX, pubX, err := Ed25519PrivateToX25519(identity)
	if err != nil {
		return nil, Result{}, err
	}
	local, err := ecdh.X25519().NewPrivateKey(privX[:])
	if err != nil {
		return nil, Result{}, err
	}
	var s symmetricState
	s.initialize(suite, prologue(carrier))
	s.mixHash(pubX[:])
	ie, err := ecdh.X25519().NewPublicKey(msg1[:32])
	if err != nil {
		return nil, Result{}, err
	}
	s.mixHash(msg1[:32])
	es, err := local.ECDH(ie)
	if err != nil {
		return nil, Result{}, err
	}
	if err := s.mixKey(es); err != nil {
		return nil, Result{}, err
	}
	static, err := s.decryptAndHash(msg1[32 : 32+48])
	if err != nil {
		return nil, Result{}, err
	}
	is, err := ecdh.X25519().NewPublicKey(static)
	if err != nil {
		return nil, Result{}, err
	}
	ss, err := local.ECDH(is)
	if err != nil {
		return nil, Result{}, err
	}
	if err := s.mixKey(ss); err != nil {
		return nil, Result{}, err
	}
	ckSS := s.ck
	payload, err := s.decryptAndHash(msg1[32+48:])
	if err != nil {
		return nil, Result{}, err
	}
	in, ek, err := parseP1(payload)
	if err != nil {
		return nil, Result{}, err
	}
	zeroRTT := zeroRTTSecret(in.KEX, ckSS, s.h)
	in.Peer = [32]byte(static)
	if in.Peer == pubX {
		return nil, Result{}, errors.New("handshake with self")
	}
	out, err := authorize(in)
	if err != nil {
		return nil, Result{}, err
	}
	if len(out.Parameters) > maxCarrierParameters {
		return nil, Result{}, errors.New("carrier parameters too long")
	}
	if replay != nil && !replay.Accept(in.Peer, [32]byte(msg1[:32]), in.Timestamp) {
		return nil, Result{}, ErrHandshakeReplay
	}
	pq, ct, err := in.KEX.encapsulate(ek)
	if err != nil {
		return nil, Result{}, err
	}
	defer clear(pq)
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, Result{}, err
	}
	ePub := e.PublicKey().Bytes()
	msg2 := append(make([]byte, 0, 32+p2Header+len(out.Parameters)+len(ct)+TagSize), ePub...)
	s.mixHash(ePub)
	ee, err := e.ECDH(ie)
	if err != nil {
		return nil, Result{}, err
	}
	if err := s.mixKey(ee); err != nil {
		return nil, Result{}, err
	}
	se, err := e.ECDH(is)
	if err != nil {
		return nil, Result{}, err
	}
	if err := s.mixKey(se); err != nil {
		return nil, Result{}, err
	}
	msg2 = s.encryptAndHash(msg2, appendP2(nil, out.Index, out.Parameters, ct))
	r, err := s.result(in.KEX, false, pq)
	if err != nil {
		return nil, Result{}, err
	}
	r.Peer, r.PeerIndex, r.PeerParameters, r.ZeroRTT = in.Peer, in.Index, in.Parameters, zeroRTT
	return msg2, r, nil
}

// result derives the Link keys once message 2 is mixed in. With x25519 they
// are the split keys; a hybrid exchange mixes the ML-KEM secret into each, and
// an ML-KEM-only exchange derives them from the secret alone.
func (s *symmetricState) result(kex KEX, initiator bool, pq []byte) (Result, error) {
	i2r, r2i := s.split()
	if kex != X25519 {
		var err error
		if i2r, err = linkKey(kex, i2r, pq, s.h, "i2r"); err != nil {
			return Result{}, err
		}
		if r2i, err = linkKey(kex, r2i, pq, s.h, "r2i"); err != nil {
			return Result{}, err
		}
	}
	r := Result{Suite: s.suite, KEX: kex, LinkID: s.h, Send: i2r, Receive: r2i}
	if !initiator {
		r.Send, r.Receive = r2i, i2r
	}
	return r, nil
}

// linkKey mixes the ML-KEM secret into a direction's key: hybrid exchanges
// keep the X25519 key, ML-KEM-only exchanges use the secret alone.
func linkKey(kex KEX, split [32]byte, pq []byte, h [32]byte, direction string) ([32]byte, error) {
	ikm := pq
	if kex == X25519MLKEM768 || kex == X25519MLKEM1024 {
		ikm = append(split[:], pq...)
		defer clear(ikm)
	}
	raw, err := hkdf.Key(sha256.New, ikm, h[:], "GraphNet v3 "+kex.Name()+" "+direction, 32)
	return [32]byte(raw), err
}

// P1: ver ‖ kex ‖ idx_i(4) ‖ ts(8) ‖ cp_len(2) ‖ cp ‖ [ek]
func appendP1(dst []byte, kex KEX, index uint32, ts uint64, parameters, ek []byte) []byte {
	dst = append(dst, version, byte(kex))
	dst = binary.BigEndian.AppendUint32(dst, index)
	dst = binary.BigEndian.AppendUint64(dst, ts)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(parameters)))
	dst = append(dst, parameters...)
	return append(dst, ek...)
}

func parseP1(raw []byte) (Initiation, []byte, error) {
	var in Initiation
	if len(raw) < p1Header || raw[0] != version || !KEX(raw[1]).Valid() {
		return in, nil, errMalformed
	}
	in.KEX = KEX(raw[1])
	in.Index = binary.BigEndian.Uint32(raw[2:6])
	in.Timestamp = binary.BigEndian.Uint64(raw[6:14])
	size := int(binary.BigEndian.Uint16(raw[14:16]))
	rest := raw[p1Header:]
	if in.Timestamp == 0 || size > maxCarrierParameters || len(rest) != size+in.KEX.encapsulationKeySize() {
		return in, nil, errMalformed
	}
	in.Parameters = bytes.Clone(rest[:size])
	return in, rest[size:], nil
}

// P2: ver ‖ idx_r(4) ‖ cp_len(2) ‖ cp ‖ [ct]
func appendP2(dst []byte, index uint32, parameters, ct []byte) []byte {
	dst = append(dst, version)
	dst = binary.BigEndian.AppendUint32(dst, index)
	dst = binary.BigEndian.AppendUint16(dst, uint16(len(parameters)))
	dst = append(dst, parameters...)
	return append(dst, ct...)
}

func parseP2(raw []byte, kex KEX) (uint32, []byte, []byte, error) {
	if len(raw) < p2Header || raw[0] != version {
		return 0, nil, nil, errMalformed
	}
	index := binary.BigEndian.Uint32(raw[1:5])
	size := int(binary.BigEndian.Uint16(raw[5:7]))
	rest := raw[p2Header:]
	if size > maxCarrierParameters || len(rest) != size+kex.ciphertextSize() {
		return 0, nil, nil, errMalformed
	}
	return index, bytes.Clone(rest[:size]), rest[size:], nil
}

// nextTimestamp is the clock in nanoseconds, strictly increasing within the
// process so that two handshakes never share one.
func nextTimestamp() uint64 {
	for {
		prev := lastStamp.Load()
		next := max(uint64(max(int64(1), time.Now().UnixNano())), prev+1)
		if lastStamp.CompareAndSwap(prev, next) {
			return next
		}
	}
}

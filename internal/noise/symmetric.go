package noise

import (
	"crypto/hmac"
	"hash"

	"golang.org/x/crypto/blake2s"
)

// symmetricState is Noise's: the handshake hash h, the chaining key ck, and
// the current key k with its counter.
type symmetricState struct {
	suite  Suite
	h, ck  [32]byte
	k      aead
	hasKey bool
	n      uint64
}

func newBLAKE2s() hash.Hash {
	h, _ := blake2s.New256(nil)
	return h
}

func blake2sSum(parts ...[]byte) (out [32]byte) {
	h := newBLAKE2s()
	for _, p := range parts {
		h.Write(p)
	}
	h.Sum(out[:0])
	return out
}

func hmacBLAKE2s(key []byte, parts ...[]byte) (out [32]byte) {
	m := hmac.New(newBLAKE2s, key)
	for _, p := range parts {
		m.Write(p)
	}
	m.Sum(out[:0])
	return out
}

// hkdf2 is Noise's HKDF with HMAC-BLAKE2s and two outputs.
func hkdf2(ck [32]byte, ikm []byte) (a, b [32]byte) {
	temp := hmacBLAKE2s(ck[:], ikm)
	a = hmacBLAKE2s(temp[:], []byte{1})
	b = hmacBLAKE2s(temp[:], a[:], []byte{2})
	return a, b
}

// initialize starts the state for suite; every protocol name is longer than
// 32 bytes, so h starts as its hash.
func (s *symmetricState) initialize(suite Suite, prologue []byte) {
	s.suite = suite
	s.h = blake2sSum([]byte(suite.protocolName()))
	s.ck = s.h
	s.mixHash(prologue)
}

func (s *symmetricState) mixHash(data []byte) { s.h = blake2sSum(s.h[:], data) }

func (s *symmetricState) mixKey(ikm []byte) error {
	var k [32]byte
	s.ck, k = hkdf2(s.ck, ikm)
	a, err := newAEAD(s.suite, k)
	s.k, s.hasKey, s.n = a, true, 0
	return err
}

func (s *symmetricState) encryptAndHash(dst, plaintext []byte) []byte {
	start := len(dst)
	dst = s.k.seal(dst, s.n, s.h[:], plaintext)
	s.n++
	s.mixHash(dst[start:])
	return dst
}

func (s *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	plaintext, err := s.k.open(nil, s.n, s.h[:], ciphertext)
	if err != nil {
		return nil, err
	}
	s.n++
	s.mixHash(ciphertext)
	return plaintext, nil
}

// split returns the initiator-to-responder and responder-to-initiator keys.
func (s *symmetricState) split() (i2r, r2i [32]byte) { return hkdf2(s.ck, nil) }

package noise

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/chacha20poly1305"
)

// Suite is a cipher suite, chosen per network and sent in clear before
// message 1. Its protocol name enters the handshake hash, so a changed suite
// byte fails message 1.
type Suite uint8

const (
	ChaChaPoly Suite = 0x01
	AESGCM     Suite = 0x02
	// AES128GCM keys AES-128 with the first 16 bytes of each 32-byte key.
	AES128GCM Suite = 0x03
)

// TagSize is the AEAD tag of every suite.
const TagSize = 16

var errSuite = errors.New("unsupported cipher suite")

func (s Suite) Valid() bool { return s >= ChaChaPoly && s <= AES128GCM }

func (s Suite) protocolName() string {
	switch s {
	case ChaChaPoly:
		return "Noise_IK_25519_ChaChaPoly_BLAKE2s"
	case AESGCM:
		return "Noise_IK_25519_AESGCM_BLAKE2s"
	default:
		return "Noise_IK_25519_AES128GCM_BLAKE2s"
	}
}

// aead is one key of a suite. Its nonce is 4 zero bytes and the 64-bit
// counter, little endian for ChaChaPoly and big endian for the AES suites.
type aead struct {
	cipher.AEAD
	littleEndian bool
}

func newAEAD(s Suite, key [32]byte) (aead, error) {
	var a cipher.AEAD
	var err error
	switch s {
	case ChaChaPoly:
		a, err = chacha20poly1305.New(key[:])
		return aead{a, true}, err
	case AESGCM, AES128GCM:
		size := 32
		if s == AES128GCM {
			size = 16
		}
		var block cipher.Block
		if block, err = aes.NewCipher(key[:size]); err == nil {
			a, err = cipher.NewGCM(block)
		}
		return aead{a, false}, err
	default:
		return aead{}, errSuite
	}
}

func (a aead) nonce(n uint64) (nonce [12]byte) {
	if a.littleEndian {
		binary.LittleEndian.PutUint64(nonce[4:], n)
	} else {
		binary.BigEndian.PutUint64(nonce[4:], n)
	}
	return nonce
}

func (a aead) seal(dst []byte, n uint64, ad, plaintext []byte) []byte {
	nonce := a.nonce(n)
	return a.Seal(dst, nonce[:], plaintext, ad)
}

func (a aead) open(dst []byte, n uint64, ad, ciphertext []byte) ([]byte, error) {
	nonce := a.nonce(n)
	return a.Open(dst, nonce[:], ciphertext, ad)
}

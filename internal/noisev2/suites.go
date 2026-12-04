package noisev2

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"

	flynn "github.com/flynn/noise"
	"golang.org/x/crypto/chacha20poly1305"
)

func cipherFunction(suite Suite) flynn.CipherFunc {
	switch suite {
	case ChaChaPoly:
		return flynn.CipherChaChaPoly // Preserve existing v1 handshakes and messages.
	case AES256GCM:
		return flynn.CipherAESGCM
	case AES128GCM, XChaChaPoly:
		return extendedCipher{suite}
	default:
		panic("unvalidated cipher suite")
	}
}

// AES128GCM and XChaChaPoly are GraphNet extensions to Noise's CipherFunc.
// Distinct names domain-separate their handshake transcripts and derived keys.
type extendedCipher struct{ suite Suite }

func (c extendedCipher) CipherName() string {
	if c.suite == AES128GCM {
		return "AES128GCM"
	}
	return "XChaChaPoly"
}
func (c extendedCipher) Cipher(key [32]byte) flynn.Cipher {
	var aead cipher.AEAD
	var err error
	if c.suite == AES128GCM {
		// Noise derives 32 key bytes; this suite uses the first 16 as its AES key.
		var block cipher.Block
		block, err = aes.NewCipher(key[:16])
		if err == nil {
			aead, err = cipher.NewGCM(block)
		}
	} else {
		aead, err = chacha20poly1305.NewX(key[:])
	}
	if err != nil {
		panic(err)
	} // All key and nonce sizes are fixed above.
	return counterCipher{aead: aead, extendedNonce: c.suite == XChaChaPoly}
}

type counterCipher struct {
	aead          cipher.AEAD
	extendedNonce bool
}

func (c counterCipher) nonce(sequence uint64) []byte {
	if c.extendedNonce {
		var nonce [chacha20poly1305.NonceSizeX]byte
		binary.LittleEndian.PutUint64(nonce[16:], sequence)
		return nonce[:]
	}
	var nonce [12]byte
	binary.BigEndian.PutUint64(nonce[4:], sequence)
	return nonce[:]
}
func (c counterCipher) Encrypt(dst []byte, sequence uint64, ad, plaintext []byte) []byte {
	return c.aead.Seal(dst, c.nonce(sequence), plaintext, ad)
}
func (c counterCipher) Decrypt(dst []byte, sequence uint64, ad, ciphertext []byte) ([]byte, error) {
	return c.aead.Open(dst, c.nonce(sequence), ciphertext, ad)
}

// Suite names a cipher suite. The name is part of the derived keys' labels.
type Suite string

const (
	ChaChaPoly  Suite = "chacha20-poly1305"
	AES256GCM   Suite = "aes-256-gcm"
	AES128GCM   Suite = "aes-128-gcm"
	XChaChaPoly Suite = "xchacha20-poly1305"
)

func (s Suite) valid() bool {
	switch s {
	case ChaChaPoly, AES256GCM, AES128GCM, XChaChaPoly:
		return true
	}
	return false
}

// KEX names a key exchange. The name is part of the derived keys' labels.
type KEX string

const (
	X25519          KEX = "x25519"
	X25519MLKEM768  KEX = "x25519-mlkem768"
	X25519MLKEM1024 KEX = "x25519-mlkem1024"
	MLKEM768        KEX = "mlkem768"
	MLKEM1024       KEX = "mlkem1024"
)

func (k KEX) valid() bool {
	switch k {
	case X25519, X25519MLKEM768, X25519MLKEM1024, MLKEM768, MLKEM1024:
		return true
	}
	return false
}

// Carrier names the carrier a handshake runs on; the initiator's hello
// states it.
type Carrier string

const (
	UDP  Carrier = "udp"
	TCP  Carrier = "tcp"
	QUIC Carrier = "quic"
	WS   Carrier = "ws"
	WSS  Carrier = "wss"
)

func (c Carrier) valid() bool {
	switch c {
	case UDP, TCP, QUIC, WS, WSS:
		return true
	}
	return false
}

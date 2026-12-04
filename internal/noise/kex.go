package noise

import (
	"crypto/mlkem"
	"errors"
)

// KEX is the key exchange, chosen per network and carried in P1. With an
// ML-KEM exchange the initiator sends an encapsulation key in P1 and the
// responder its ciphertext in P2; the shared secret enters the Link keys.
type KEX uint8

var errEncapsulationKey = errors.New("invalid ML-KEM encapsulation key")

const (
	X25519          KEX = 0x00
	X25519MLKEM768  KEX = 0x01
	X25519MLKEM1024 KEX = 0x02
	MLKEM768        KEX = 0x03
	MLKEM1024       KEX = 0x04
)

func (k KEX) Valid() bool { return k <= MLKEM1024 }

// Name is the key exchange's name in the Link key labels.
func (k KEX) Name() string {
	return [...]string{"x25519", "x25519-mlkem768", "x25519-mlkem1024", "mlkem768", "mlkem1024"}[k]
}

func (k KEX) mlkem1024() bool { return k == X25519MLKEM1024 || k == MLKEM1024 }

func (k KEX) encapsulationKeySize() int {
	switch {
	case k == X25519:
		return 0
	case k.mlkem1024():
		return mlkem.EncapsulationKeySize1024
	default:
		return mlkem.EncapsulationKeySize768
	}
}

func (k KEX) ciphertextSize() int {
	switch {
	case k == X25519:
		return 0
	case k.mlkem1024():
		return mlkem.CiphertextSize1024
	default:
		return mlkem.CiphertextSize768
	}
}

// generate returns a fresh encapsulation key and its decapsulation.
func (k KEX) generate() ([]byte, func([]byte) ([]byte, error), error) {
	switch {
	case k == X25519:
		return nil, nil, nil
	case k.mlkem1024():
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
	default:
		dk, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, nil, err
		}
		return dk.EncapsulationKey().Bytes(), dk.Decapsulate, nil
	}
}

// encapsulate returns the shared secret and ciphertext for ek.
func (k KEX) encapsulate(ek []byte) (secret, ciphertext []byte, err error) {
	switch {
	case k == X25519:
		return nil, nil, nil
	case k.mlkem1024():
		key, err := mlkem.NewEncapsulationKey1024(ek)
		if err != nil {
			return nil, nil, errEncapsulationKey
		}
		secret, ciphertext = key.Encapsulate()
		return secret, ciphertext, nil
	default:
		key, err := mlkem.NewEncapsulationKey768(ek)
		if err != nil {
			return nil, nil, errEncapsulationKey
		}
		secret, ciphertext = key.Encapsulate()
		return secret, ciphertext, nil
	}
}

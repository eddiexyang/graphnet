package noise

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"math/big"
	"slices"
	"testing"

	"golang.org/x/crypto/curve25519"
)

// montgomeryU maps an Ed25519 public key to its Montgomery u-coordinate,
// u = (1 + y) / (1 - y) mod 2^255 - 19, with big integers instead of the
// field arithmetic Ed25519PublicToX25519 relies on.
func montgomeryU(pub ed25519.PublicKey) [32]byte {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	le := slices.Clone([]byte(pub))
	le[31] &= 0x7f // the sign of x
	slices.Reverse(le)
	y := new(big.Int).SetBytes(le)
	one := big.NewInt(1)
	num := new(big.Int).Add(one, y)
	den := new(big.Int).Sub(one, y)
	den.Mod(den, p)
	u := new(big.Int).Mul(num, den.ModInverse(den, p))
	u.Mod(u, p)
	var out [32]byte
	be := u.FillBytes(make([]byte, 32))
	slices.Reverse(be)
	copy(out[:], be)
	return out
}

// The X25519 key pair derived from an Ed25519 identity is one key pair, and
// its public half is the Montgomery form of the Ed25519 public key.
func TestEd25519ToX25519(t *testing.T) {
	// RFC 8032, section 7.1, test 1.
	seed, _ := hex.DecodeString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
	keys := []ed25519.PrivateKey{ed25519.NewKeyFromSeed(seed)}
	for range 32 {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, key)
	}
	for i, key := range keys {
		privX, pubX, err := Ed25519PrivateToX25519(key)
		if err != nil {
			t.Fatal(err)
		}
		derived, err := curve25519.X25519(privX[:], curve25519.Basepoint)
		if err != nil || !bytes.Equal(derived, pubX[:]) {
			t.Fatalf("key %d: the X25519 private key does not give its public key", i)
		}
		pub := key.Public().(ed25519.PublicKey)
		fromPublic, err := Ed25519PublicToX25519(pub)
		if err != nil || fromPublic != pubX {
			t.Fatalf("key %d: the public key converts to another X25519 key", i)
		}
		if montgomeryU(pub) != pubX {
			t.Fatalf("key %d: not the Montgomery form of the Ed25519 key", i)
		}
		digest := sha512.Sum512(key.Seed())
		if !bytes.Equal(privX[1:31], digest[1:31]) {
			t.Fatalf("key %d: the private scalar is not the Ed25519 one", i)
		}
	}
	privX, pubX, _ := Ed25519PrivateToX25519(keys[0])
	if got := hex.EncodeToString(privX[:]); got != "307c83864f2833cb427a2ef1c00a013cfdff2768d980c0a3a520f006904de94f" {
		t.Fatal("RFC 8032 test 1 X25519 private key:", got)
	}
	if got := hex.EncodeToString(pubX[:]); got != "d85e07ec22b0ad881537c2f44d662d1a143cf830c57aca4305d85c7a90f6b62e" {
		t.Fatal("RFC 8032 test 1 X25519 public key:", got)
	}
}

// Points of small order have no X25519 identity behind them.
func TestEd25519ToX25519RejectsSmallOrder(t *testing.T) {
	identity := make([]byte, 32)
	identity[0] = 1
	if _, err := Ed25519PublicToX25519(identity); err == nil {
		t.Fatal("the identity point converted")
	}
	if _, err := Ed25519PublicToX25519(make([]byte, 31)); err == nil {
		t.Fatal("a short key converted")
	}
}

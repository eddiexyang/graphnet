package noisev2

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"errors"

	"filippo.io/edwards25519"
)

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

// Package noisev2 is the peer protocol v2 handshake, removed once every
// carrier runs v3. It authenticates peers with a Noise IK handshake over their
// Ed25519 identities, and encrypts Link messages with the resulting cipher
// states.
package noisev2

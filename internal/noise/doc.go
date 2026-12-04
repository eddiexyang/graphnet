// Package noise is the peer handshake and the Link ciphers: a Noise IK
// handshake over X25519 keys mapped from the Nodes' Ed25519 identities, with
// an optional ML-KEM exchange, and the cipher states that seal Link messages
// with the keys it yields.
package noise

package noise

import (
	"crypto/ed25519"
	"testing"
)

// Peers choose every byte these parsers see; none may panic.
func FuzzRespond(f *testing.F) {
	i, _ := NewInitiator(InitiatorConfig{Identity: initiatorKey, Peer: responderKey.Public().(ed25519.PublicKey), Suite: ChaChaPoly, KEX: X25519, Carrier: UDP, Index: 1})
	msg1, _ := i.Message1()
	f.Add(msg1)
	f.Fuzz(func(t *testing.T, raw []byte) {
		Respond(responderKey, ChaChaPoly, UDP, raw, nil, accept(X25519))
	})
}

func FuzzPayloads(f *testing.F) {
	f.Add(appendP1(nil, X25519, 1, 2, []byte("cp"), nil))
	f.Fuzz(func(t *testing.T, raw []byte) {
		parseP1(raw)
		for kex := X25519; kex <= MLKEM1024; kex++ {
			parseP2(raw, kex)
		}
	})
}

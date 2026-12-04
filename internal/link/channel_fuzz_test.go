package link

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Handshake initiation arrives from anyone who can reach the port.
func FuzzRespondHandshake(f *testing.F) {
	seedA, seedB := make([]byte, ed25519.SeedSize), make([]byte, ed25519.SeedSize)
	seedA[0], seedB[0] = 1, 2
	keyA, keyB := ed25519.NewKeyFromSeed(seedA), ed25519.NewKeyFromSeed(seedB)
	a := noise.Config{Network: testutil.ID(1).Wire(), Edge: testutil.ID(2).Wire(), Local: testutil.ID(3).Wire(), Peer: testutil.ID(4).Wire(), Carrier: noise.UDP, KEX: noise.X25519, Suite: noise.ChaChaPoly, Identity: keyA, PeerIdentity: keyB.Public().(ed25519.PublicKey), Initiator: true}
	b := a
	b.Local, b.Peer, b.Identity, b.PeerIdentity, b.Initiator = a.Peer, a.Local, keyB, keyA.Public().(ed25519.PublicKey), false
	initHS, _ := noise.NewHandshake(a)
	msg1, _, _ := initHS.Write()
	f.Add(msg1)
	f.Fuzz(func(t *testing.T, raw []byte) {
		noise.RespondHandshake(keyB, bytes.Clone(raw), nil, func(noise.ClientHello) (noise.Config, error) {
			return b, nil
		})
	})
}

// An established channel receives whatever its transport delivers, such as
// forged data messages. None may panic.
func FuzzChannelDecode(f *testing.F) {
	_, receiver := channelPair(f)
	f.Add(append([]byte{wire.CarrierData}, make([]byte, 30)...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) == 0 {
			return
		}
		receiver.decode(context.Background(), bytes.Clone(raw))
	})
}

// channelPair returns two ends of an established TCP channel.
func channelPair(tb testing.TB) (*NoiseChannel, *NoiseChannel) {
	tb.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	seedA, seedB := make([]byte, ed25519.SeedSize), make([]byte, ed25519.SeedSize)
	seedA[0], seedB[0] = 1, 2
	keyA, keyB := ed25519.NewKeyFromSeed(seedA), ed25519.NewKeyFromSeed(seedB)
	a := noise.Config{Network: testutil.ID(1).Wire(), Edge: testutil.ID(2).Wire(), Local: testutil.ID(3).Wire(), Peer: testutil.ID(4).Wire(), Carrier: noise.TCP, KEX: noise.X25519, Suite: noise.ChaChaPoly, Identity: keyA, PeerIdentity: keyB.Public().(ed25519.PublicKey)}
	b := a
	b.Local, b.Peer, b.Identity, b.PeerIdentity = a.Peer, a.Local, keyB, keyA.Public().(ed25519.PublicKey)
	x, y := net.Pipe()
	accepted := make(chan *NoiseChannel, 1)
	go func() {
		channel, _ := AcceptChannel(ctx, carrier.NewStream(y), noise.TCP, keyB, nil, func(noise.ClientHello) (noise.Config, error) { return b, nil })
		accepted <- channel
	}()
	sender, err := DialChannel(ctx, carrier.NewStream(x), a)
	if err != nil {
		tb.Fatal(err)
	}
	receiver := <-accepted
	if receiver == nil {
		tb.Fatal("no channel")
	}
	tb.Cleanup(func() { sender.Close(); receiver.Close() })
	return sender, receiver
}

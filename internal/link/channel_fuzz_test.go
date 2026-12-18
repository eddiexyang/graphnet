package link

import (
	"context"
	"testing"

	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// A peer chooses every byte of the frames a channel opens; none may panic.
func FuzzChannelOpen(f *testing.F) {
	f.Add([]byte{wire.UDPData, 0, 0, 0, 1, 0, 0, 0, 0})
	f.Add(make([]byte, 40))
	f.Add(append([]byte{0x80, 1, 0, 0, 1}, make([]byte, 17)...))
	f.Add(append([]byte{wire.SyncUDP, 0, 1}, make([]byte, 25)...))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, kind := range []noise.Carrier{noise.UDP, noise.TCP} {
			p := channels(t, kind, noise.ChaChaPoly, noise.X25519)
			frame := append([]byte(nil), raw...)
			if kind == noise.TCP {
				if len(frame) < wire.StreamHeaderSize {
					continue
				}
			} else if len(frame) == 0 || frame[0] == wire.UDPData && len(frame) <= wire.UDPDataHeaderSize+wire.TagSize {
				continue
			}
			p.acceptor.open(context.Background(), frame)
		}
	})
}

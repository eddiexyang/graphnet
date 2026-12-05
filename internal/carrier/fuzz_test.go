package carrier

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// STUN replies arrive on the shared data socket from anyone.
func FuzzSTUN(f *testing.F) {
	f.Add(make([]byte, 20))
	f.Fuzz(func(t *testing.T, raw []byte) {
		decodeSTUN(raw)
		parseSTUNResponse(raw, true)
		parseSTUNResponse(raw, false)
	})
}

// A stream peer chooses every header and byte.
func FuzzStreamReceive(f *testing.F) {
	f.Add(frame(1, []byte("abc")))
	f.Add(make([]byte, 32))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, shared := range []bool{false, true} {
			a, b := net.Pipe()
			go func() { a.Write(raw); a.Close() }()
			s := NewStream(b, shared)
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			for {
				l, err := s.Accept(ctx)
				if err != nil {
					break
				}
				frames, err := l.ReceiveOwnedBatch(ctx)
				for _, f := range frames {
					index, size, err := wire.ParseStreamHeader(f.Data)
					if err != nil || index != l.Index() || len(f.Data) != wire.StreamHeaderSize+size || !bytes.Contains(raw, f.Data) {
						t.Fatal("stream returned an invalid frame")
					}
				}
				packetbuf.ReleaseAll(frames)
				if err != nil || !shared {
					break
				}
			}
			cancel()
			s.Close()
			a.Close()
		}
	})
}

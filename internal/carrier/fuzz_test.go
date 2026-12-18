package carrier

import (
	"bytes"
	"context"
	"net"
	"net/netip"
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

// Anyone can send to the UDP port: the demultiplexer takes any datagram
// without panicking, and creates at most one pending Link per Init.
func FuzzUDPReceive(f *testing.F) {
	f.Add([]byte{wire.UDPInit, 1})
	f.Add(append([]byte{wire.UDPInit, 1}, make([]byte, 112)...))
	f.Add(append([]byte{wire.UDPData, 0, 0, 0, 1}, make([]byte, 40)...))
	f.Add([]byte{0xc0, 0, 0, 0, 1})
	hub, err := ListenUDP(context.Background(), "127.0.0.1:0")
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { hub.Close() })
	socket := hub.sockets[0]
	remote := netip.MustParseAddrPort("192.0.2.1:4000")
	f.Fuzz(func(t *testing.T, raw []byte) {
		hub.receivePackets(socket, []udpPacket{{raw: raw, remote: remote}})
		for {
			select {
			case d := <-hub.accept:
				d.Close()
				continue
			default:
			}
			break
		}
	})
}

func FuzzCompactHeader(f *testing.F) {
	f.Add([]byte{0x80, 0, 1, 0, 0})
	f.Add([]byte{0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		wire.CompactDatagram(b)
		if i, n, err := wire.ParseShortTCP(b); err == nil {
			var h [3]byte
			wire.PutShortTCP(h[:], i, n)
			if !bytes.Equal(h[:], b[:3]) {
				t.Fatalf("%x", b)
			}
		}
	})
}

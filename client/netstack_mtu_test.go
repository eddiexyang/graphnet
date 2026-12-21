package client

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// A connection made before the MTU shrinks goes on, in packets of the new
// size: none is fragmented.
func TestSetMTUReachesOpenConnections(t *testing.T) {
	for _, addrs := range [][2]string{{"100.96.0.1/24", "100.96.0.2/24"}, {"fd00::1/64", "fd00::2/64"}} {
		open := func(addr string) *netstack {
			n, err := newNetstack(tunnel.Config{Name: "t", Address: netip.MustParsePrefix(addr), MTU: 1500})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { n.Close() })
			return n
		}
		near, far := open(addrs[0]), open(addrs[1])
		shrunk := make(chan struct{})
		tooBig := make(chan int, 1)
		pipe := func(from, to *netstack, check bool) {
			for {
				packet := from.link.Next(from.ctx)
				if packet == nil {
					return
				}
				select {
				case <-shrunk:
					raw := packet.ToView().AsSlice()
					size := len(raw)
					if packet.GSOOptions.Type != stack.GSONone {
						size = min(size, packet.HeaderSize()+int(packet.GSOOptions.MSS))
					}
					fragment := raw[0]>>4 == 4 && header.IPv4(raw).More() || raw[0]>>4 == 6 && raw[6] == 44
					if check && (size > 1300 || fragment) {
						select {
						case tooBig <- size:
						default:
						}
					}
				default:
				}
				_ = to.WriteTCPPacket(packet)
				packet.DecRef()
			}
		}
		go pipe(near, far, true)
		go pipe(far, near, false)
		to := netip.AddrPortFrom(netip.MustParsePrefix(addrs[1]).Addr(), 80)
		listener, err := gonet.ListenTCP(far.stack, fullAddress(to), far.protocol())
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		port, release, err := near.allocPort()
		if err != nil {
			t.Fatal(err)
		}
		bound, err := near.bindTCP(port, release)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := bound.connect(ctx, to)
		if err != nil {
			t.Fatal(err)
		}
		server, err := listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 4<<20)
		rand.Read(payload)
		half := len(payload) / 2
		read := func(c net.Conn, n int) []byte {
			got := make([]byte, n)
			c.SetReadDeadline(time.Now().Add(10 * time.Second))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatal(err)
			}
			return got
		}
		go conn.Write(payload[:half])
		if !bytes.Equal(read(server, half), payload[:half]) {
			t.Fatal("bytes changed")
		}
		if err := near.SetMTU(1300); err != nil {
			t.Fatal(err)
		}
		close(shrunk)
		go conn.Write(payload[half:])
		if !bytes.Equal(read(server, len(payload)-half), payload[half:]) {
			t.Fatal("bytes changed")
		}
		select {
		case size := <-tooBig:
			t.Fatalf("%s: a packet of %d bytes, or a fragment, on a link of 1300", addrs[0], size)
		default:
		}
	}
}

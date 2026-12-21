package streamproxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// A Network whose MTU shrinks keeps its access connections: they go on in
// packets of the new size, none of them a fragment.
func TestEngineSetMTUReachesOpenConnections(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	application := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(1024, 1500, "")
	application.CreateNIC(1, link)
	application.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{})
	application.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	payload := make([]byte, 2<<20)
	rand.Read(payload)
	half := len(payload) / 2
	shrunk := make(chan struct{})
	var limit, tooBig atomic.Int64
	limit.Store(1500)
	engine, err := NewEngine(ctx, 1500, func(raw []byte) error {
		if int64(len(raw)) > limit.Load() || header.IPv4(raw).More() {
			tooBig.Add(1)
		}
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(bytes.Clone(raw))})
		link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
		return nil
	}, func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error) {
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			b.Write(payload[:half])
			<-shrunk
			b.Write(payload[half:])
		}()
		return halfPipe{a}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		engine.Close()
		application.Close()
		link.Close()
	}()
	go func() {
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			engine.Inject(view.AsSlice())
			view.Release()
			p.DecRef()
		}
	}()
	conn, err := gonet.DialContextTCP(ctx, application, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(15 * time.Second))
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got[:half]); err != nil {
		t.Fatal(err)
	}
	engine.SetMTU(1300)
	limit.Store(1300)
	close(shrunk)
	if _, err := io.ReadFull(conn, got[half:]); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("bytes changed")
	}
	if n := tooBig.Load(); n != 0 {
		t.Fatalf("%d packets were fragments or larger than the MTU", n)
	}
}

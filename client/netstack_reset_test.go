package client

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// Resetting a stack's connections tells every far end, more of them than the
// stack's queue holds and through a slow reader, before it returns.
func TestResetConnectionsReachesEveryFarEnd(t *testing.T) {
	const conns = netstackQueue + 200
	open := func(addr string) *netstack {
		n, err := newNetstack(tunnel.Config{Name: "t", Address: netip.MustParsePrefix(addr), MTU: 1400})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { n.Close() })
		return n
	}
	near, far := open("100.96.0.1/24"), open("100.96.0.2/24")
	var slow sync.Map
	pipe := func(from, to *netstack) {
		for {
			packet := from.link.Next(from.ctx)
			if packet == nil {
				return
			}
			if _, ok := slow.Load(from); ok {
				time.Sleep(20 * time.Microsecond)
			}
			_ = to.WriteTCPPacket(packet)
			packet.DecRef()
		}
	}
	go pipe(near, far)
	go pipe(far, near)
	listener, err := gonet.ListenTCP(far.stack, fullAddress(netip.MustParseAddrPort("100.96.0.2:80")), far.protocol())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, conns)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var farEnds []net.Conn
	var nearEnds []*gonet.TCPConn
	for range conns {
		port, release, err := near.allocPort()
		if err != nil {
			t.Fatal(err)
		}
		bound, err := near.bindTCP(port, release)
		if err != nil {
			t.Fatal(err)
		}
		conn, err := bound.connect(ctx, netip.MustParseAddrPort("100.96.0.2:80"))
		if err != nil {
			t.Fatal(err)
		}
		nearEnds = append(nearEnds, conn.(*gonet.TCPConn))
		select {
		case conn := <-accepted:
			farEnds = append(farEnds, conn)
		case <-ctx.Done():
			t.Fatalf("connection %d was not accepted", len(farEnds))
		}
	}
	// The application is done with a third of them, and half done with another:
	// the far ends, which go on sending, have seen a FIN.
	for i, conn := range nearEnds {
		if i%3 != 0 {
			conn.CloseWrite()
		}
	}
	for i, conn := range farEnds {
		if i%3 != 0 {
			if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
				t.Fatal(err)
			}
		}
	}
	for i, conn := range nearEnds {
		if i%3 == 1 {
			conn.Close()
		}
	}
	slow.Store(near, true)
	near.resetConnections(ctx)
	near.Close() // nothing is sent from here on
	for i, conn := range farEnds {
		var err error
		for end := time.Now().Add(2 * time.Second); err == nil && time.Now().Before(end); time.Sleep(time.Millisecond) {
			_ = conn.SetWriteDeadline(end)
			_, err = conn.Write([]byte("x"))
		}
		var timeout net.Error
		if err == nil || errors.As(err, &timeout) && timeout.Timeout() {
			t.Fatalf("far end %d of %d was not told: %v", i, conns, err)
		}
	}
}

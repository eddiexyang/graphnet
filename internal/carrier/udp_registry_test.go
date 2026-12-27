package carrier

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/sockets"
)

// Under a Registry hook the UDP socket holds each peer a Link sends to, and
// each STUN server while a transaction with it lasts, and nothing after.
func TestUDPHoldsItsPeersInTheRegistry(t *testing.T) {
	registry := sockets.NewRegistry()
	ctx := sockets.With(context.Background(), sockets.Hooks{Registry: registry})
	hub, err := ListenUDP(ctx, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	local := uint16(hub.LocalAddr().(*net.UDPAddr).Port)
	peer := netip.MustParseAddrPort("127.0.0.1:9")
	link, err := hub.Dial(peer)
	if err != nil {
		t.Fatal(err)
	}
	if !registry.Has(sockets.Tuple{Protocol: sockets.UDP, Local: local, Remote: peer}) || registry.Len() != 1 {
		t.Fatalf("the Link's peer is not held: %d", registry.Len())
	}
	link.Close()
	if registry.Len() != 0 {
		t.Fatal("a closed Link's peer is still held")
	}

	// A STUN server that never answers: held while the transaction waits.
	server, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	address := server.LocalAddr().(*net.UDPAddr).AddrPort()
	probe, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { hub.STUNBinding(probe, address); close(done) }()
	buf := make([]byte, 1500)
	server.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := server.ReadFromUDP(buf); err != nil {
		t.Fatalf("no STUN request: %v", err)
	}
	if !registry.Has(sockets.Tuple{Protocol: sockets.UDP, Local: local, Remote: address}) {
		t.Fatal("the STUN server is not held during its transaction")
	}
	cancel()
	<-done
	if registry.Len() != 0 {
		t.Fatal("the STUN server is still held after its transaction")
	}

	// Peers still open when the socket closes are released with it.
	if _, err := hub.Dial(peer); err != nil {
		t.Fatal(err)
	}
	hub.Close()
	if registry.Len() != 0 {
		t.Fatal("peers of a closed socket are still held")
	}
}

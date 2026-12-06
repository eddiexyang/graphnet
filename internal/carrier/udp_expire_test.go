package carrier

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/wire"
)

func closed(d *Datagram) bool {
	select {
	case <-d.done:
		return true
	default:
		return false
	}
}

// A session whose handshake has not completed expires 10 s after it began;
// an authenticated one, 2 min after its last authenticated packet.
func TestUDPSessionExpiry(t *testing.T) {
	hub, err := ListenUDP(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	pending, err := hub.Dial(netip.MustParseAddrPort("192.0.2.1:9"))
	if err != nil {
		t.Fatal(err)
	}
	authenticated, err := hub.Dial(netip.MustParseAddrPort("192.0.2.2:9"))
	if err != nil {
		t.Fatal(err)
	}
	authenticated.Authenticated()
	start := time.Unix(0, max(pending.lastSeen.Load(), authenticated.lastSeen.Load()))

	hub.expire(start.Add(udpPendingLifetime - time.Second))
	if closed(pending) || closed(authenticated) {
		t.Fatal("a session expired early")
	}
	hub.mu.Lock()
	held := hub.pending
	hub.mu.Unlock()
	hub.expire(start.Add(udpPendingLifetime + time.Second))
	if !closed(pending) {
		t.Fatal("an unauthenticated session outlived 10 s")
	}
	if closed(authenticated) {
		t.Fatal("an authenticated session expired at 10 s")
	}
	hub.mu.Lock()
	freed := hub.pending
	hub.mu.Unlock()
	if freed != held-1 {
		t.Fatalf("pending sessions %d after expiry, want %d", freed, held-1)
	}

	authenticated.Alive()
	last := time.Unix(0, authenticated.lastSeen.Load())
	hub.expire(last.Add(udpIdleLifetime - time.Second))
	if closed(authenticated) {
		t.Fatal("an authenticated session expired before 2 min idle")
	}
	hub.expire(last.Add(udpIdleLifetime + time.Second))
	if !closed(authenticated) {
		t.Fatal("an authenticated session outlived 2 min idle")
	}
}

// Packets that do not authenticate keep no session alive.
func TestUDPForgedTrafficKeepsNoSessionAlive(t *testing.T) {
	hub, err := ListenUDP(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()
	peer, err := hub.Dial(netip.MustParseAddrPort(sender.LocalAddr().String()))
	if err != nil {
		t.Fatal(err)
	}
	before := peer.lastSeen.Load()
	time.Sleep(10 * time.Millisecond)
	forged := make([]byte, wire.UDPDataHeaderSize, wire.UDPDataHeaderSize+32)
	wire.PutUDPDataHeader(forged, peer.index, 1)
	forged = append(forged, make([]byte, 32)...)
	for range 20 {
		if _, err := sender.WriteTo(forged, hub.LocalAddr()); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if peer.lastSeen.Load() != before {
		t.Fatal("forged packets kept an unauthenticated session alive")
	}
}

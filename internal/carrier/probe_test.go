package carrier

import (
	"context"
	"crypto/rand"
	"net"
	"net/url"
	"testing"
	"time"
)

// silent fails when anything arrives on conn within a short wait.
func silent(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, err := conn.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("%s drew %d bytes", what, n)
	}
}

// A probe of the shared UDP port gets no answer, whatever its first byte.
func TestUDPPortAnswersNoProbe(t *testing.T) {
	hub, err := ListenUDP(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer hub.Close()
	prober, err := net.DialUDP("udp", nil, hub.LocalAddr().(*net.UDPAddr))
	if err != nil {
		t.Fatal(err)
	}
	defer prober.Close()
	garbage := make([]byte, 1200)
	for _, first := range []byte{0x00, 0x01, 0x02, 0x03, 0x40, 0x80, 0xc0, 0xff} {
		rand.Read(garbage)
		garbage[0] = first
		prober.Write(garbage)
	}
	silent(t, prober, "a UDP probe")
}

func mustURL(t testing.TB, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

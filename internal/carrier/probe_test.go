package carrier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
	quic "github.com/eddiexyang/graphnet/internal/quic"
)

// silent fails when anything arrives on conn within a short wait.
func silent(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, err := conn.Read(make([]byte, 2048)); err == nil {
		t.Fatalf("%s drew %d bytes", what, n)
	}
}

// quicHub listens on a fresh UDP hub and admits only allowed.
func quicHub(t *testing.T, identity ed25519.PrivateKey, allowed ed25519.PublicKey) (*QUICHub, netip.AddrPort) {
	t.Helper()
	udp, err := ListenUDP(context.Background(), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	var key [32]byte
	rand.Read(key[:])
	hub, err := udp.EnableQUIC(QUICConfig{Identity: identity, ResetKey: key, Replay: &noise.ReplayFilter{}, Authorize: func(in noise.Initiation) (ed25519.PublicKey, error) {
		x, _ := noise.Ed25519PublicToX25519(allowed)
		if in.Peer != x {
			return nil, errors.New("unknown peer")
		}
		return allowed, nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	return hub, udp.LocalAddr().(*net.UDPAddr).AddrPort()
}

// A probe of the shared UDP port gets no answer: not garbage, not a QUIC v1
// Initial, not a handshake from an unknown identity. A known one connects.
func TestUDPPortAnswersNoProbe(t *testing.T) {
	_, identity, _ := ed25519.GenerateKey(nil)
	_, dialIdentity, _ := ed25519.GenerateKey(nil)
	_, strangerIdentity, _ := ed25519.GenerateKey(nil)
	hub, target := quicHub(t, identity, dialIdentity.Public().(ed25519.PublicKey))

	prober, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		t.Fatal(err)
	}
	defer prober.Close()
	garbage := make([]byte, 1200)
	for _, first := range []byte{0x00, 0x01, 0x02, 0x03, 0x80, 0xc0, 0xff} {
		rand.Read(garbage)
		garbage[0] = first
		prober.Write(garbage)
	}
	silent(t, prober, "a UDP probe")

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	stranger, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	if _, err = quic.Dial(ctx, stranger, net.UDPAddrFromAddrPort(target), &tls.Config{InsecureSkipVerify: true}, &quic.Config{HandshakeIdleTimeout: time.Second}); err == nil {
		t.Fatal("a QUIC v1 Initial was answered")
	}

	public := identity.Public().(ed25519.PublicKey)
	dial := QUICDial{Peer: public, Suite: noise.AES128GCM, KEX: noise.X25519, MTU: 1440}
	strangerHub, _ := quicHub(t, strangerIdentity, public)
	strangerCtx, strangerCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer strangerCancel()
	if _, err := strangerHub.DialAt(strangerCtx, mustURL(t, "quic://"+target.String()), 4, netip.Addr{}, dial); err == nil {
		t.Fatal("an unknown identity connected")
	}

	client, _ := quicHub(t, dialIdentity, public)
	accepted := make(chan *QUIC, 1)
	go func() {
		link, _ := hub.Accept(context.Background())
		accepted <- link
	}()
	dialCtx, dialCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer dialCancel()
	conn, err := client.DialAt(dialCtx, mustURL(t, "quic://"+target.String()), 4, netip.Addr{}, dial)
	if err != nil {
		t.Fatal("a known dial failed:", err)
	}
	defer conn.Close()
	hello := []byte{wire.MsgHello, 1, 2, 3}
	ip := append([]byte{wire.MsgIP, 64}, bytes.Repeat([]byte{9}, 1440)...)
	if err := conn.SendBatch(dialCtx, [][]byte{hello, ip}); err != nil {
		t.Fatal(err)
	}
	var peer *QUIC
	select {
	case peer = <-accepted:
		defer peer.Close()
	case <-dialCtx.Done():
		t.Fatal("no accepted QUIC Link")
	}
	if peer.Keys().LinkID != conn.Keys().LinkID || !bytes.Equal(peer.Peer(), dialIdentity.Public().(ed25519.PublicKey)) {
		t.Fatal("the two sides disagree")
	}
	got := map[byte][]byte{}
	for len(got) < 2 {
		batch, err := peer.ReceiveOwnedBatch(dialCtx)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range batch {
			got[b.Data[0]] = bytes.Clone(b.Data)
		}
		packetbuf.ReleaseAll(batch)
	}
	if !bytes.Equal(got[wire.MsgHello], hello) || !bytes.Equal(got[wire.MsgIP], ip) {
		t.Fatal("a message changed")
	}
}

func mustURL(t testing.TB, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

package quic

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
)

// testNoise is a stand-in handshake: each side sends [length 2][params],
// and the keys are fixed. The server refuses when refuse is set.
type testNoise struct{ refuse bool }

func framed(params []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(params))), params...)
}

func unframed(data []byte) ([]byte, bool) {
	if len(data) < 2 || len(data) < 2+int(binary.BigEndian.Uint16(data)) {
		return nil, false
	}
	return data[2 : 2+binary.BigEndian.Uint16(data)], true
}

var testKeys = NoiseKeys{Suite: 3, Client: [32]byte{1}, Server: [32]byte{2}}

func (testNoise) ClientMessage(params []byte) ([]byte, error) { return framed(params), nil }

func (testNoise) ReadServerMessage(data []byte) (NoiseKeys, []byte, bool, error) {
	params, ok := unframed(data)
	return testKeys, params, ok, nil
}

func (n testNoise) Respond(data, params []byte) ([]byte, NoiseKeys, []byte, bool, error) {
	if n.refuse {
		return nil, NoiseKeys{}, nil, false, errors.New("refused")
	}
	peer, ok := unframed(data)
	return framed(params), testKeys, peer, ok, nil
}

func noiseConfig(refuse bool) *Config {
	return &Config{Versions: []Version{VersionGraphNet}, EnableDatagrams: true, NewHandshake: func() NoiseHandshake { return testNoise{refuse: refuse} }, HandshakeIdleTimeout: time.Second}
}

func TestNoiseHandshakeCarriesStreamsAndDatagrams(t *testing.T) {
	ln := listenNoise(t, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *Conn, 1)
	go func() {
		c, _ := ln.Accept(ctx)
		accepted <- c
	}()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transport{Conn: socket}
	defer tr.Close()
	client, err := tr.Dial(ctx, ln.Addr(), &tls.Config{}, noiseConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	if _, ok := client.NoiseHandshake().(testNoise); !ok {
		t.Fatal("no handshake on the connection")
	}
	if client.ConnectionState().Version != protocol.VersionGraphNet {
		t.Fatalf("version %s", client.ConnectionState().Version)
	}
	server := <-accepted
	if server == nil {
		t.Fatal("no accepted connection")
	}
	defer server.CloseWithError(0, "")
	str, err := client.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("noise"), 10000)
	go func() { str.Write(payload); str.Close() }()
	peer, err := server.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(peer)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("stream data changed", err)
	}
	if err := client.SendDatagram([]byte("datagram")); err != nil {
		t.Fatal(err)
	}
	if d, err := server.ReceiveDatagram(ctx); err != nil || string(d) != "datagram" {
		t.Fatal("datagram lost", err)
	}
	select {
	case <-server.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("server handshake not complete")
	}
}

// A server that refuses the client's message, or the connection before it,
// sends nothing back.
func TestNoiseServerSilentOnRefusal(t *testing.T) {
	t.Run("handshake", func(t *testing.T) { testNoiseSilence(t, listenNoise(t, true, nil)) })
	t.Run("connection", func(t *testing.T) {
		testNoiseSilence(t, listenNoise(t, false, func(context.Context, *ClientInfo) (context.Context, error) {
			return nil, errors.New("full")
		}))
	})
}

func testNoiseSilence(t *testing.T, ln *Listener) {
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	received := make(chan int, 1)
	tap := &countingConn{PacketConn: socket, received: received}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	tr := &Transport{Conn: tap}
	defer tr.Close()
	if _, err := tr.Dial(ctx, ln.Addr(), &tls.Config{}, noiseConfig(false)); err == nil {
		t.Fatal("a refused client connected")
	}
	if n := len(received); n != 0 {
		t.Fatalf("the server answered %d times", n)
	}
}

// countingConn is a plain net.PacketConn, so that QUIC reads through
// ReadFrom.
type countingConn struct {
	net.PacketConn
	received chan int
}

func (c *countingConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(b)
	if err == nil {
		select {
		case c.received <- n:
		default:
		}
	}
	return n, addr, err
}

func listenNoise(t *testing.T, refuse bool, connContext func(context.Context, *ClientInfo) (context.Context, error)) *Listener {
	t.Helper()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transport{Conn: socket, ConnContext: connContext}
	t.Cleanup(func() { tr.Close() })
	ln, err := tr.Listen(&tls.Config{}, noiseConfig(refuse))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// Under Noise a DATAGRAM frame ends its packet without a length, so a
// packet of size n carries n-30 bytes with 8-byte connection IDs; the server
// sends packets of the client's size whatever its own configuration.
func TestNoiseDatagramFillsPacket(t *testing.T) {
	const size = 1300
	clientConfig := noiseConfig(false)
	clientConfig.InitialPacketSize = size
	clientConfig.DisablePathMTUDiscovery = true
	serverConfig := noiseConfig(false)
	serverConfig.DisablePathMTUDiscovery = true
	transport := func() *Transport {
		socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if err != nil {
			t.Fatal(err)
		}
		tr := &Transport{Conn: socket, ConnectionIDLength: 8}
		t.Cleanup(func() { tr.Close() })
		return tr
	}
	ln, err := transport().Listen(&tls.Config{}, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *Conn, 1)
	go func() {
		c, _ := ln.Accept(ctx)
		accepted <- c
	}()
	client, err := transport().Dial(ctx, ln.Addr(), &tls.Config{}, clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server := <-accepted
	if server == nil {
		t.Fatal("no accepted connection")
	}
	defer server.CloseWithError(0, "")
	// The server learns the size from the client's parameters.
	select {
	case <-server.HandshakeComplete():
	case <-ctx.Done():
		t.Fatal("server handshake not complete")
	}
	for _, c := range [][2]*Conn{{client, server}, {server, client}} {
		from, to := c[0], c[1]
		var tooLarge *DatagramTooLargeError
		if err := from.SendDatagram(make([]byte, size-29)); !errors.As(err, &tooLarge) || tooLarge.MaxDatagramPayloadSize != size-30 {
			t.Fatalf("an oversized datagram: %v", err)
		}
		full := bytes.Repeat([]byte{7}, size-30)
		for range 3 {
			if err := from.SendDatagram(full); err != nil {
				t.Fatal(err)
			}
			if d, err := to.ReceiveDatagram(ctx); err != nil || !bytes.Equal(d, full) {
				t.Fatal("datagram changed", err)
			}
		}
	}
}

// Packets far larger than 1452 bytes carry stream data. The test runs in a
// process of its own, since the packet size only grows.
func TestNoiseJumboPacketsCarryStreams(t *testing.T) {
	if os.Getenv("QUIC_JUMBO_TEST") == "" {
		cmd := exec.Command(os.Args[0], "-test.run=^TestNoiseJumboPacketsCarryStreams$")
		cmd.Env = append(os.Environ(), "QUIC_JUMBO_TEST=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}
	const size = 9032
	SetMaxPacketSize(size)
	config := noiseConfig(false)
	config.InitialPacketSize = size
	config.DisablePathMTUDiscovery = true
	ln := listenNoise(t, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *Conn, 1)
	go func() {
		c, _ := ln.Accept(ctx)
		accepted <- c
	}()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transport{Conn: socket, AllowFragmentation: true}
	defer tr.Close()
	client, err := tr.Dial(ctx, ln.Addr(), &tls.Config{}, config)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	server := <-accepted
	if server == nil {
		t.Fatal("no accepted connection")
	}
	defer server.CloseWithError(0, "")
	payload := bytes.Repeat([]byte("jumbo"), 1<<20)
	for _, c := range [][2]*Conn{{client, server}, {server, client}} {
		go func() {
			str, err := c[0].OpenStreamSync(ctx)
			if err != nil {
				return
			}
			str.Write(payload)
			str.Close()
		}()
		str, err := c[1].AcceptStream(ctx)
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(str)
		if err != nil || !bytes.Equal(got, payload) {
			t.Fatal("stream data changed", err)
		}
	}
}

// A 1-RTT packet validates the client's address, so a server sends more
// than three times what it received.
func TestNoiseServerLeavesAmplificationLimit(t *testing.T) {
	ln := listenNoise(t, false, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	accepted := make(chan *Conn, 1)
	go func() {
		c, _ := ln.Accept(ctx)
		accepted <- c
	}()
	socket, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transport{Conn: socket}
	defer tr.Close()
	client, err := tr.Dial(ctx, ln.Addr(), &tls.Config{}, noiseConfig(false))
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseWithError(0, "")
	// The server completes on the client's first 1-RTT packet.
	if err := client.SendDatagram([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	if server == nil {
		t.Fatal("no accepted connection")
	}
	defer server.CloseWithError(0, "")
	payload := bytes.Repeat([]byte("down"), 1<<18)
	go func() {
		str, err := server.OpenStreamSync(ctx)
		if err != nil {
			return
		}
		str.Write(payload)
		str.Close()
	}()
	str, err := client.AcceptStream(ctx)
	if err != nil {
		t.Fatal(err)
	}
	str.SetReadDeadline(time.Now().Add(2 * time.Second))
	got, err := io.ReadAll(str)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("server data stalled", len(got), err)
	}
}

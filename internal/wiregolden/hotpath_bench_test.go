package wiregolden

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// Hot-path benchmarks, compared across changes with benchstat: allocs/op
// must not increase.

func BenchmarkStreamSealOpen(b *testing.B) {
	for _, suite := range []noise.Suite{noise.ChaChaPoly, noise.AES128GCM} {
		b.Run(map[noise.Suite]string{noise.ChaChaPoly: "chacha20-poly1305", noise.AES128GCM: "aes-128-gcm"}[suite], func(b *testing.B) {
			_, _, ir, rr := handshake(b, suite, noise.X25519)
			seal, _ := noise.NewStreamSealer(suite, ir.Send)
			open, _ := noise.NewStreamOpener(suite, rr.Receive)
			plain := bytes.Repeat([]byte{7}, 1400)
			ad := []byte{0, 0, 0, 1, 5, 136}
			dst := make([]byte, 0, 2048)
			b.SetBytes(int64(len(plain)))
			b.ReportAllocs()
			for b.Loop() {
				sealed := seal.Seal(dst[:0], ad, plain)
				if _, err := open.Open(ad, sealed); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkDatagramSealOpen(b *testing.B) {
	_, _, ir, rr := handshake(b, noise.AES128GCM, noise.X25519)
	seal, _ := noise.NewDatagramSealer(ir.Suite, ir.Send)
	open, _ := noise.NewDatagramOpener(rr.Suite, rr.Receive)
	plain := bytes.Repeat([]byte{7}, 1400)
	ad := make([]byte, 9)
	dst := make([]byte, 0, 2048)
	b.SetBytes(int64(len(plain)))
	b.ReportAllocs()
	for b.Loop() {
		n := seal.Next()
		sealed := seal.Seal(dst[:0], n, ad, plain)
		if _, _, err := open.Open(open.Counter(uint32(n)), ad, sealed); err != nil {
			b.Fatal(err)
		}
	}
}

func tcpConns(b *testing.B) (net.Conn, net.Conn) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accepted <- c
	}()
	x, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		b.Fatal(err)
	}
	return x, <-accepted
}

// channelPair returns a dialer and acceptor after their handshake.
func channelPair(b *testing.B, kind noise.Carrier) (*link.NoiseChannel, *link.NoiseChannel) {
	ctx := context.Background()
	pub := responderKey.Public().(ed25519.PublicKey)
	ipub := initiatorKey.Public().(ed25519.PublicKey)
	var dialConn carrier.Conn
	acceptConn := make(chan carrier.Conn, 1)
	switch kind {
	case noise.TCP:
		x, y := tcpConns(b)
		var err error
		if dialConn, err = carrier.NewStream(x, false).Open(link.StreamIndex(ipub, pub)); err != nil {
			b.Fatal(err)
		}
		go func() {
			l, _ := carrier.NewStream(y, false).Accept(ctx)
			acceptConn <- l
		}()
	case noise.UDP:
		hubA, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		hubB, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() { hubA.Close(); hubB.Close() })
		if dialConn, err = hubA.Dial(netip.MustParseAddrPort(hubB.LocalAddr().String())); err != nil {
			b.Fatal(err)
		}
		go func() {
			d, _ := hubB.Accept(ctx)
			acceptConn <- d
		}()
	}
	accepted := make(chan *link.NoiseChannel, 1)
	go func() {
		ch, _ := link.AcceptChannel(ctx, <-acceptConn, kind, responderKey, nil, func(noise.Initiation) (ed25519.PublicKey, error) { return ipub, nil })
		accepted <- ch
	}()
	dialer, err := link.DialChannel(ctx, dialConn, link.DialConfig{Identity: initiatorKey, Peer: pub, Suite: noise.AES128GCM, KEX: noise.X25519, Carrier: kind})
	if err != nil {
		b.Fatal(err)
	}
	acceptor := <-accepted
	if acceptor == nil {
		b.Fatal("accept failed")
	}
	b.Cleanup(func() { dialer.Close(); acceptor.Close() })
	return dialer, acceptor
}

// BenchmarkChannelBatch sends 32 x 1400-byte messages per iteration and
// receives them as owned buffers, as a Link does.
func BenchmarkChannelBatch(b *testing.B) {
	for _, kind := range []noise.Carrier{noise.TCP, noise.UDP} {
		b.Run(map[noise.Carrier]string{noise.TCP: "tcp", noise.UDP: "udp"}[kind], func(b *testing.B) {
			dialer, acceptor := channelPair(b, kind)
			msgs := make([][]byte, 32)
			for i := range msgs {
				msgs[i] = append([]byte{0x10, 0x20}, bytes.Repeat([]byte{byte(i)}, 1398)...)
			}
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			b.SetBytes(32 * 1400)
			b.ReportAllocs()
			for b.Loop() {
				if err := dialer.SendBatch(ctx, msgs); err != nil {
					b.Fatal(err)
				}
				got := 0
				for got < len(msgs) {
					rctx, rcancel := context.WithTimeout(ctx, 200*time.Millisecond)
					bufs, err := acceptor.ReceiveOwnedBatch(rctx)
					rcancel()
					if err != nil {
						if kind == noise.UDP {
							break // datagram loss on a saturated socket is not a failure
						}
						b.Fatal(err)
					}
					got += len(bufs)
					packetbuf.ReleaseAll(bufs)
				}
			}
		})
	}
}

func BenchmarkWireHeader(b *testing.B) {
	for _, profile := range []string{"tcp", "tcp-short", "udp", "udp-short"} {
		b.Run(profile, func(b *testing.B) {
			var h [64]byte
			b.ReportAllocs()
			for i := uint64(0); b.Loop(); i++ {
				switch profile {
				case "tcp":
					wire.PutStreamHeader(h[:], 1, 1418)
					if _, n, err := wire.ParseStreamHeader(h[:]); n != 1418 || err != nil {
						b.Fatal(err)
					}
				case "tcp-short":
					wire.PutShortTCP(h[:], 1, 1417)
					if _, n, err := wire.ParseShortTCP(h[:]); n != 1417 || err != nil {
						b.Fatal(err)
					}
				case "udp":
					wire.PutUDPDataHeader(h[:], 1, uint32(i))
					if id, ok := wire.UDPReceiver(h[:]); !ok || id != 1 || wire.UDPCounterLow(h[:]) != uint32(i) {
						b.Fatal("counter")
					}
				case "udp-short":
					wire.PutShortUDP(h[:], 1, i)
					if id, n, size := wire.CompactDatagram(h[:]); id != 1 || n != i&0xffffff || size != wire.CompactUDPHeader {
						b.Fatal("short header")
					}
				}
			}
		})
	}
}

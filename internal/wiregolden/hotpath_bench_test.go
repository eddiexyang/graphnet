package wiregolden

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noisev2"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// Hot-path benchmarks compared before and after the refactor with benchstat:
// allocs/op must not increase.

func sessions(b *testing.B, suite model.CipherSuite) (*noisev2.Session, *noisev2.Session) {
	hs, err := noisev2.NewHandshake(config(model.KEXX25519, suite, model.UDP, true))
	if err != nil {
		b.Fatal(err)
	}
	msg1, _, err := hs.Write()
	if err != nil {
		b.Fatal(err)
	}
	msg2, rs, err := noisev2.RespondHandshake(responderKey, msg1, nil, func(noisev2.ClientHello) (noisev2.Config, error) {
		return config(model.KEXX25519, suite, model.UDP, false), nil
	})
	if err != nil {
		b.Fatal(err)
	}
	is, err := hs.Read(msg2)
	if err != nil {
		b.Fatal(err)
	}
	return is, rs
}

func BenchmarkSessionSealOpen(b *testing.B) {
	for _, suite := range []model.CipherSuite{model.ChaCha20Poly1305, model.AES128GCM} {
		b.Run(string(suite), func(b *testing.B) {
			is, rs := sessions(b, suite)
			plain := bytes.Repeat([]byte{7}, 1400)
			dst := make([]byte, 0, 2048)
			b.SetBytes(int64(len(plain)))
			b.ReportAllocs()
			for b.Loop() {
				c, err := is.SealAppend(dst[:0], plain)
				if err != nil {
					b.Fatal(err)
				}
				if _, err := rs.OpenInPlace(c); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkSessionBatch(b *testing.B) {
	is, rs := sessions(b, model.AES128GCM)
	plains := make([][]byte, 64)
	for i := range plains {
		plains[i] = bytes.Repeat([]byte{byte(i)}, 1400)
	}
	storage := make([][]byte, 64)
	for i := range storage {
		storage[i] = make([]byte, 0, 2048)
	}
	dst := make([][]byte, 64)
	b.SetBytes(64 * 1400)
	b.ReportAllocs()
	for b.Loop() {
		for i := range dst {
			dst[i] = storage[i][:0]
		}
		if err := is.SealBatchAppend(dst, plains); err != nil {
			b.Fatal(err)
		}
		for _, err := range rs.OpenBatchInPlace(dst) {
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}

// channelPair returns an established dialer/acceptor Channel pair.
func channelPair(b *testing.B, kind model.Transport) (*link.NoiseChannel, *link.NoiseChannel, func()) {
	ctx := context.Background()
	var dialConn carrier.Conn
	acceptConn := make(chan carrier.Conn, 1)
	var closers []func() error
	switch kind {
	case model.TCP:
		x, y := tcpPair(b)
		dialConn = carrier.NewStream(x)
		acceptConn <- carrier.NewStream(y)
	case model.UDP:
		hubA, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		hubB, err := carrier.ListenUDP(ctx, "127.0.0.1:0")
		if err != nil {
			b.Fatal(err)
		}
		closers = append(closers, hubA.Close, hubB.Close)
		hubA.EnableHeaderProtection(initiatorKey.Public().(ed25519.PublicKey))
		hubB.EnableHeaderProtection(responderKey.Public().(ed25519.PublicKey))
		if dialConn, err = hubA.Dial(netip.MustParseAddrPort(hubB.LocalAddr().String())); err != nil {
			b.Fatal(err)
		}
		go func() {
			c, err := hubB.Accept(ctx)
			if err != nil {
				c = nil
			}
			acceptConn <- c
		}()
	}
	res := make(chan *link.NoiseChannel, 1)
	go func() {
		c := <-acceptConn
		if c == nil {
			res <- nil
			return
		}
		ch, err := link.AcceptChannel(ctx, c, noisev2.Carrier(kind), responderKey, nil, func(noisev2.ClientHello) (noisev2.Config, error) {
			return config(model.KEXX25519, model.AES128GCM, kind, false), nil
		})
		if err != nil {
			ch = nil
		}
		res <- ch
	}()
	dialer, err := link.DialChannel(ctx, dialConn, config(model.KEXX25519, model.AES128GCM, kind, true))
	if err != nil {
		b.Fatal(err)
	}
	acceptor := <-res
	if acceptor == nil {
		b.Fatal("accept failed")
	}
	return dialer, acceptor, func() {
		dialer.Close()
		acceptor.Close()
		for _, c := range closers {
			c()
		}
	}
}

// BenchmarkChannelBatch sends 32 x 1400-byte messages per iteration and
// receives them as owned buffers, as a Link does.
func BenchmarkChannelBatch(b *testing.B) {
	for _, kind := range []model.Transport{model.TCP, model.UDP} {
		b.Run(string(kind), func(b *testing.B) {
			dialer, acceptor, done := channelPair(b, kind)
			defer done()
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
						if kind == model.UDP {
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

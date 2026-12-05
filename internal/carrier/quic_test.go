package carrier

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// quicPair returns a dialed QUIC Link and the one its peer accepted, on a
// network of MTU mtu.
func quicPair(t *testing.T, mtu int) (dialer, acceptor *QUIC) {
	t.Helper()
	_, identity, _ := ed25519.GenerateKey(nil)
	_, dialIdentity, _ := ed25519.GenerateKey(nil)
	public := identity.Public().(ed25519.PublicKey)
	hub, target := quicHub(t, identity, dialIdentity.Public().(ed25519.PublicKey))
	client, _ := quicHub(t, dialIdentity, public)
	SetQUICMTU(mtu)
	accepted := make(chan *QUIC, 1)
	go func() {
		l, _ := hub.Accept(context.Background())
		accepted <- l
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	dialer, err := client.DialAt(ctx, mustURL(t, "quic://"+target.String()), 4, netip.Addr{}, QUICDial{Peer: public, Suite: noise.ChaChaPoly, KEX: noise.X25519MLKEM768, MTU: mtu})
	if err != nil {
		t.Fatal(err)
	}
	// The acceptor hands on the connection once stream 0 opens.
	if err := dialer.Send(ctx, []byte{wire.MsgHello}); err != nil {
		t.Fatal(err)
	}
	select {
	case acceptor = <-accepted:
	case <-ctx.Done():
		t.Fatal("no accepted QUIC Link")
	}
	t.Cleanup(func() { dialer.Close(); acceptor.Close() })
	receive(t, acceptor, 1)
	return dialer, acceptor
}

func receive(t *testing.T, q *QUIC, want int) [][]byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var got [][]byte
	for len(got) < want {
		batch, err := q.ReceiveOwnedBatch(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range batch {
			got = append(got, bytes.Clone(b.Data))
		}
		packetbuf.ReleaseAll(batch)
	}
	return got
}

// An IP message of the network's MTU fills a packet; one byte more is
// dropped and the Link carries on.
func TestQUICDatagramHoldsMTU(t *testing.T) {
	for _, mtu := range []int{1280, 1440, 9000} {
		dialer, acceptor := quicPair(t, mtu)
		ctx := context.Background()
		fits := append([]byte{wire.MsgIP, 64}, bytes.Repeat([]byte{1}, mtu)...)
		over := append([]byte{wire.MsgIP, 64}, bytes.Repeat([]byte{2}, mtu+1)...)
		ping := []byte{wire.MsgPing, 1}
		for _, pair := range [][2]*QUIC{{dialer, acceptor}, {acceptor, dialer}} {
			if err := pair[0].SendBatch(ctx, [][]byte{over, fits, ping}); err != nil {
				t.Fatal(mtu, err)
			}
			got := receive(t, pair[1], 2)
			if !bytes.Contains(bytes.Join(got, nil), fits) || bytes.Contains(bytes.Join(got, nil), over) {
				t.Fatal(mtu, "wrong datagrams arrived")
			}
		}
	}
}

// Per-hop streams carry bytes both ways, on jumbo packets too.
func TestQUICSubstreams(t *testing.T) {
	for _, mtu := range []int{1440, 9000} {
		dialer, acceptor := quicPair(t, mtu)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		payload := bytes.Repeat([]byte("hop"), 1<<20)
		for _, pair := range [][2]*QUIC{{dialer, acceptor}, {acceptor, dialer}} {
			go func() {
				s, err := pair[0].OpenSubstream(ctx, 3, true)
				if err != nil {
					return
				}
				s.Write(payload)
				s.CloseWrite()
			}()
			s, err := pair[1].AcceptSubstream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			s.SetReadDeadline(time.Now().Add(5 * time.Second))
			got, err := io.ReadAll(s)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatal(mtu, len(got), err)
			}
		}
	}
}

// A dialer moves its connection to a fresh socket; the acceptor follows and
// messages keep flowing both ways.
func TestQUICMigrate(t *testing.T) {
	dialer, acceptor := quicPair(t, 1440)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	before := dialer.LocalAddr().String()
	if err := dialer.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := acceptor.Migrate(ctx); err == nil {
		t.Fatal("the acceptor migrated")
	}
	// The acceptor switches once a non-probing packet arrives on the new
	// path.
	message := []byte{wire.MsgPing, 7}
	for acceptor.RemoteAddr().String() == before {
		if err := dialer.Send(ctx, message); err != nil {
			t.Fatal(err)
		}
		receive(t, acceptor, 1)
		if ctx.Err() != nil {
			t.Fatal("the acceptor still sends to the old socket")
		}
	}
	if err := acceptor.Send(ctx, message); err != nil {
		t.Fatal(err)
	}
	receive(t, dialer, 1)
}

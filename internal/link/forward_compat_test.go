package link

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/wire"
)

// A message of a kind a later version added is ignored: the Link stays open
// and delivers what follows. A known kind it does not expect still closes it.
func TestLinkIgnoresAnUnknownKind(t *testing.T) {
	a, b := pipePair()
	l := newTestLink(t, a, Options{})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, kind := range []byte{0x0D, 0x0F, 0x11, 0x14, 0x1D, 0x7F} {
		if err := b.Send(ctx, []byte{kind, 1, 2, 3}); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte{0x45, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19}
	frame := testFrame(t, payload)
	if err := b.Send(ctx, append([]byte{wire.MsgIP, 9}, payload...)); err != nil {
		t.Fatal(err)
	}
	if got := receiveFrame(t, l); !bytes.Equal(got, frame) {
		t.Fatalf("delivered %x, want %x", got, frame)
	}
	select {
	case <-l.Done():
		t.Fatal("the Link closed on a kind a later version added")
	default:
	}

	// HELLO_ACK on an accepted Link is a known kind out of place.
	a2, b2 := pipePair()
	accepted := newTestLink(t, a2, Options{Accepted: true})
	if err := b2.Send(ctx, wire.AppendHelloAck(nil)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-accepted.Done():
	case <-ctx.Done():
		t.Fatal("an accepted Link kept a HELLO_ACK")
	}
}

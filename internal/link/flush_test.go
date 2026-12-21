package link

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// slowChannel takes its time for every message, as a Link behind a full
// kernel buffer does, and counts the packets written.
type slowChannel struct {
	Channel
	mu      sync.Mutex
	packets int
}

func (c *slowChannel) Send(ctx context.Context, raw []byte) error {
	time.Sleep(5 * time.Millisecond)
	if err := c.Channel.Send(ctx, raw); err != nil {
		return err
	}
	if raw[0] == wire.MsgIP || raw[0] == wire.MsgData {
		c.mu.Lock()
		c.packets++
		c.mu.Unlock()
	}
	return nil
}

// After Flush the Link can close without losing a packet sent before it.
func TestFlushWritesWhatIsQueued(t *testing.T) {
	near, far := pipePair()
	slow := &slowChannel{Channel: near}
	l := newTestLink(t, slow, Options{})
	newTestLink(t, far, Options{})
	frame := testFrame(t, []byte{0x45, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19})
	for range 40 {
		if err := l.Send(context.Background(), frame); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := l.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	slow.mu.Lock()
	written := slow.packets
	slow.mu.Unlock()
	if written != 40 {
		t.Fatalf("%d of 40 packets written", written)
	}
	// A Link that ended, or a caller that gave up, does not wait.
	short, stop := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer stop()
	for range 40 {
		l.Send(context.Background(), frame)
	}
	if err := l.Flush(short); err != context.DeadlineExceeded {
		t.Fatal(err)
	}
	l.Close()
	if err := l.Flush(ctx); err != net.ErrClosed {
		t.Fatal(err)
	}
}

// lateChannel reads each message late, as a peer behind a long path does.
type lateChannel struct{ Channel }

func (c lateChannel) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	time.Sleep(5 * time.Millisecond)
	return c.Channel.ReceiveOwnedBatch(ctx)
}

// Once Confirm returns, the peer has the packets: it delivers them all even
// though the Link ends at once and nobody had read them yet.
func TestConfirmedPacketsOutliveTheLink(t *testing.T) {
	near, far := pipePair()
	l := newTestLink(t, near, Options{})
	peer := newTestLink(t, lateChannel{far}, Options{Accepted: true})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for !l.Healthy() {
		if ctx.Err() != nil {
			t.Fatal("link did not come up")
		}
		time.Sleep(time.Millisecond)
	}
	frame := testFrame(t, []byte{0x45, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19})
	for range 40 {
		if err := l.Send(ctx, frame); err != nil {
			t.Fatal(err)
		}
	}
	if err := l.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := l.Confirm(ctx); err != nil {
		t.Fatal(err)
	}
	l.Close()
	<-peer.Done()
	received := 0
	var owners [16]*packetbuf.Buffer
	for {
		n, err := peer.ReadOwnedBatch(ctx, owners[:])
		if err != nil {
			if err != net.ErrClosed {
				t.Fatal(err)
			}
			break
		}
		packetbuf.ReleaseAll(owners[:n])
		received += n
	}
	if received != 40 {
		t.Fatalf("the peer delivered %d of 40 packets", received)
	}
	if err := peer.Confirm(ctx); err != nil {
		t.Fatal("a Link that ended has nothing to confirm:", err)
	}
}

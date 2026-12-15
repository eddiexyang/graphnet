package packetbuf

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/eddiexyang/graphnet/internal/wire"
)

// Storage returns to the pool only when its last owner releases it.
func TestBufferOwners(t *testing.T) {
	b := Get(9000)
	b.Retain()
	b.Retain()
	b.Release()
	b.Release()
	if b.Data == nil {
		t.Fatal("released while an owner remained")
	}
	b.Release()
	if b.Data != nil {
		t.Fatal("last owner did not release")
	}
	if again := Get(9000); again.refs.Load() != 0 {
		t.Fatal("a reused buffer kept its old owners")
	}
}

// Bytes dropped from the front become headroom for PrependByte.
func TestAdvanceKeepsHeadroom(t *testing.T) {
	b := Get(100)
	start := &b.Data[0]
	b.Data[0] = 7
	b.Advance(1)
	if !b.PrependByte(9) || &b.Data[0] != start || b.Data[0] != 9 || len(b.Data) != 100 {
		t.Fatal("advanced bytes were not reused")
	}
	b.Release()
}

// A full-size frame with its message byte and crypto overhead fits the frame
// class, which wastes far less than the 16 KiB class.
func TestFrameClass(t *testing.T) {
	b := Get(wire.MaxOverlayFrame + 1 + 24)
	if len(b.storage) != FrameSize {
		t.Fatalf("frame of %d bytes uses %d bytes of storage", len(b.Data), len(b.storage))
	}
	b.Release()
}

func TestQueueFinishDrainsBufferedPackets(t *testing.T) {
	q := NewQueue(4)
	b1 := Get(4)
	copy(b1.Data, "abcd")
	b2 := Get(4)
	copy(b2.Data, "efgh")
	if dropped := q.Put([]*Buffer{b1, b2}); dropped != 0 {
		t.Fatalf("dropped %d", dropped)
	}
	q.Finish()
	b3 := Get(4)
	if dropped := q.Put([]*Buffer{b3}); dropped != 1 {
		t.Fatalf("put after Finish accepted: dropped=%d", dropped)
	}
	var dst [1]*Buffer
	n, err := q.Read(context.Background(), dst[:])
	if err != nil || n != 1 || string(dst[0].Data) != "abcd" {
		t.Fatalf("first read: n=%d err=%v", n, err)
	}
	dst[0].Release()
	n, err = q.Read(context.Background(), dst[:])
	if err != nil || n != 1 || string(dst[0].Data) != "efgh" {
		t.Fatalf("second read: n=%d err=%v", n, err)
	}
	dst[0].Release()
	if n, err = q.Read(context.Background(), dst[:]); !errors.Is(err, net.ErrClosed) || n != 0 {
		t.Fatalf("post-drain read: n=%d err=%v, want net.ErrClosed", n, err)
	}
	q.Close()
}

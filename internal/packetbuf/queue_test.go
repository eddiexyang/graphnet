package packetbuf

import (
	"context"
	"net"
	"testing"
)

func TestQueueEnd(t *testing.T) {
	ctx := context.Background()
	q := NewQueue(8)
	q.Put([]*Buffer{Get(1), Get(1), Get(1)})
	q.End()
	q.End()
	if dropped := q.Put([]*Buffer{Get(1)}); dropped != 1 {
		t.Fatalf("an ended queue took a packet: dropped %d", dropped)
	}
	var dst [2]*Buffer
	for _, want := range []int{2, 1} {
		n, err := q.Read(ctx, dst[:])
		if n != want || err != nil {
			t.Fatalf("read %d, %v; want %d", n, err, want)
		}
		ReleaseAll(dst[:n])
	}
	if _, err := q.Read(ctx, dst[:]); err != net.ErrClosed {
		t.Fatal(err)
	}
	q.Close()

	q = NewQueue(8)
	q.Put([]*Buffer{Get(1)})
	q.End()
	q.Close()
	if n, err := q.Read(ctx, dst[:]); n != 0 || err != net.ErrClosed {
		t.Fatalf("a closed queue returned %d packets, %v", n, err)
	}
}

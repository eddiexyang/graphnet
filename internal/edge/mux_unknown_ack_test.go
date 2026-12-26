package edge

import (
	"context"
	"slices"
	"testing"
)

// An acknowledgement for a stream of this end that this mux never had, as
// the peer sends after this Agent restarted, resets the peer's stream; one
// for a stream that ended here is late and changes nothing.
func TestMuxResetsAnAcknowledgedUnknownStream(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := newMux(&Edge{ctx: ctx}, true, nil)
	reset := func() []uint64 {
		m.mu.Lock()
		defer m.mu.Unlock()
		ids := []uint64{}
		for _, r := range m.resets {
			ids = append(ids, r.id)
		}
		m.resets = nil
		return ids
	}

	m.mu.Lock()
	unknown := m.next // an id of this end's that no stream took
	m.mu.Unlock()
	m.receiveAck(unknown, 249, 0, 0, 0, false)
	if got := reset(); !slices.Equal(got, []uint64{unknown}) {
		t.Fatalf("resets %v after an acknowledgement for an unknown stream, want [%d]", got, unknown)
	}
	m.receiveAck(unknown, 249, 0, 0, 0, false)
	if got := reset(); len(got) != 0 {
		t.Fatalf("resets %v for a stream already reset", got)
	}

	m.mu.Lock()
	s := m.newStreamLocked(m.next)
	m.next += 2
	s.failLocked(errStreamReset)
	m.mu.Unlock()
	reset()
	m.receiveAck(s.id, 10, 0, 0, 0, false)
	if got := reset(); len(got) != 0 {
		t.Fatalf("resets %v for a late acknowledgement of a stream that ended", got)
	}
}

// A mux frame of a kind a later version added is ignored, not taken for a
// protocol error that closes the Link.
func TestMuxIgnoresAnUnknownFrameKind(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m := newMux(&Edge{ctx: ctx}, true, nil)
	frame := []byte{0x7e, 0, 0, 0, 0, 0, 0, 0, 1, 0xaa, 0xbb}
	if !m.ReceiveStream(nil, frame, nil) {
		t.Fatal("an unknown mux frame kind closed the Link")
	}
}

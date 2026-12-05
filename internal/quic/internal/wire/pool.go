package wire

import (
	"sync"

	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
)

var pool sync.Pool

func init() {
	pool.New = func() any {
		return &StreamFrame{
			Data:     make([]byte, 0, protocol.PacketBufferSize()),
			fromPool: true,
		}
	}
}

// GetStreamFrame returns a frame whose Data holds protocol.PacketBufferSize
// bytes; frames made before it grew are dropped.
func GetStreamFrame() *StreamFrame {
	for {
		f := pool.Get().(*StreamFrame)
		if cap(f.Data) == protocol.PacketBufferSize() {
			return f
		}
	}
}

func putStreamFrame(f *StreamFrame) {
	if !f.fromPool {
		return
	}
	switch size := cap(f.Data); {
	case size == protocol.PacketBufferSize():
		pool.Put(f)
	case size >= protocol.MaxPacketBufferSize && size < protocol.PacketBufferSize():
		// Made before the packet buffer size grew: dropped.
	default:
		panic("wire.PutStreamFrame called with packet of wrong size!")
	}
}

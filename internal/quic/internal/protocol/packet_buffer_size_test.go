package protocol

import "testing"

func TestSetPacketBufferSizeOnlyRaises(t *testing.T) {
	t.Cleanup(func() { packetBufferSize.Store(MaxPacketBufferSize) })
	SetPacketBufferSize(9032)
	SetPacketBufferSize(1500)
	if PacketBufferSize() != 9032 {
		t.Fatalf("packet buffer size %d", PacketBufferSize())
	}
}

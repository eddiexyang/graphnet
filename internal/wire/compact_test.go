package wire

import "testing"

func TestCompactParameters(t *testing.T) {
	for _, p := range []byte{CompactUDP, CompactTCP} {
		max := uint16(MaxUDPIndex)
		if p == CompactTCP {
			max = MaxTCPIndex
		}
		for _, i := range []uint16{1, max} {
			if CompactIndex(CompactParams(p, i), p) != i {
				t.Fatal(p, i)
			}
		}
		for _, invalid := range [][]byte{nil, {1, p, 1}, {2, p, 0, 1}, {1, p ^ 4, 0, 1}, CompactParams(p, max+1)} {
			if CompactIndex(invalid, p) != 0 {
				t.Fatalf("accepted %x", invalid)
			}
		}
	}
}

func TestCompactDatagram(t *testing.T) {
	for _, n := range []uint64{0, 1, 1<<24 - 1, 1 << 24, 1<<32 + 17, 1 << 56} {
		for _, h := range []int{CompactUDPHeader, SyncUDPHeader} {
			frame := make([]byte, h+TagSize+1)
			want := n
			if h == CompactUDPHeader {
				PutShortUDP(frame, MaxUDPIndex, n)
				want &= 0xffffff
			} else {
				PutSyncUDP(frame, MaxUDPIndex, n)
			}
			i, c, size := CompactDatagram(frame)
			if i != MaxUDPIndex || c != want || size != h {
				t.Fatalf("header %x: %d %d %d", frame, i, c, size)
			}
			for j := range len(frame) {
				if _, _, s := CompactDatagram(frame[:j]); s != 0 {
					t.Fatalf("truncated %x", frame[:j])
				}
			}
		}
	}
}

func TestCompactHop(t *testing.T) {
	for i := range 256 {
		if CanCompactIP([]byte{MsgIP, byte(i), 0x45}) != (i > 0 && i < 128) {
			t.Fatal(i)
		}
	}
}

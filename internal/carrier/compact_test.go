package carrier

import (
	"net"
	"net/netip"
	"testing"

	"github.com/eddiexyang/graphnet/internal/wire"
)

func TestDatagramAliases(t *testing.T) {
	h := &UDP{peers: make(map[uint32]*Datagram)}
	d := h.newPeerLocked(netip.MustParseAddrPort("192.0.2.1:1"), nil)
	i := d.ReserveCompact()
	if i == 0 || h.short[i] != d || h.peers[d.Index()] != d {
		t.Fatal("missing alias")
	}
	d.ReleaseCompact()
	for j := uint16(1); j <= wire.MaxUDPIndex; j++ {
		h.short[j] = &Datagram{}
	}
	if d.ReserveCompact() != 0 {
		t.Fatal("exhausted")
	}
	delete(h.short, i)
	if d.ReserveCompact() != i {
		t.Fatal("did not find last slot")
	}
	d.Close()
	if h.short[i] != nil || h.peers[d.Index()] != nil {
		t.Fatal("leaked index")
	}
}

func TestShortIndexRetirement(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	s := NewStream(a, true)
	defer s.Close()
	for j := uint32(1); j <= 512; j++ {
		l, err := s.Open(j)
		if err != nil {
			t.Fatal(err)
		}
		i := l.ReserveCompact()
		if j == 512 {
			if i != 0 {
				t.Fatal("reused retired index")
			}
		} else if uint32(i) != j || !l.EnableCompact(i) || l.EnableCompact(512) {
			t.Fatalf("alias %d", i)
		}
		l.Close()
	}
	l, err := s.Open(wire.IndexHighBit)
	if err != nil || l.ReserveCompact() != 512 {
		t.Fatalf("opposite direction %v", err)
	}
	l.Close()
}

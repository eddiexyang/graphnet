package ippkt_test

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// Peers and local applications choose every byte these parsers see; none of
// them may panic or read past the packet, whatever arrives.
func FuzzPacketParsers(f *testing.F) {
	f.Add(testutil.UDPPacket(netip.MustParseAddrPort("10.0.0.1:1"), netip.MustParseAddrPort("10.0.0.2:2"), []byte("payload")))
	f.Add(testutil.UDPPacket(netip.MustParseAddrPort("[fd00::1]:1"), netip.MustParseAddrPort("[fd00::2]:2"), []byte("payload")))
	f.Add(make([]byte, 40))
	f.Fuzz(func(t *testing.T, raw []byte) {
		ippkt.IsTCP(raw)
		ippkt.TCPFlow(raw)
		ippkt.TCPHeaderLength(raw)
		if _, err := ippkt.InspectIP(raw); err != nil {
			return
		}
		ippkt.IPHopLimit(raw)
		ippkt.DecrementIPHopLimit(bytes.Clone(raw))
		ippkt.TimeExceeded(raw, netip.MustParseAddr("10.0.0.9"))
		ippkt.SegmentTCP(bytes.Clone(raw), 536, func([]byte) error { return nil })
	})
}

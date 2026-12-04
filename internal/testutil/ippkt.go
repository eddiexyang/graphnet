package testutil

import (
	"encoding/binary"
	"net/netip"
)

// UDPDatagram returns the addresses, ports and payload of an unfragmented UDP
// packet without IPv6 extension headers.
func UDPDatagram(raw []byte) (source, destination netip.AddrPort, payload []byte, ok bool) {
	var header int
	var src, dst netip.Addr
	switch {
	case len(raw) >= 20 && raw[0]>>4 == 4:
		header = int(raw[0]&15) * 4
		if raw[9] != 17 || header < 20 || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 {
			return
		}
		src, dst = netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	case len(raw) >= 40 && raw[0]>>4 == 6:
		if raw[6] != 17 {
			return
		}
		header = 40
		src, dst = netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
	default:
		return
	}
	if header+8 > len(raw) {
		return
	}
	udp := raw[header:]
	size := int(binary.BigEndian.Uint16(udp[4:6]))
	if size < 8 || size > len(udp) {
		return
	}
	source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(udp[0:2]))
	destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(udp[2:4]))
	return source, destination, udp[8:size], true
}

// IsUDP reports UDP in the base IPv4 or IPv6 header of a validated packet.
func IsUDP(raw []byte) bool {
	if len(raw) == 0 {
		return false
	}
	switch raw[0] >> 4 {
	case 4:
		return len(raw) >= 20 && raw[9] == 17
	case 6:
		return len(raw) >= 40 && raw[6] == 17
	}
	return false
}

package ippkt

import (
	"encoding/binary"
	"errors"
	"net/netip"
)

// IsTCP recognizes TCP behind IPv4 options and IPv6 extension headers. Fragmented
// TCP enters the local stack for reassembly; it must never fall back to IP tunneling.
// InspectAddresses must validate the base IP header before calling this function.
func IsTCP(raw []byte) bool {
	if len(raw) < 20 {
		return false
	}
	if raw[0]>>4 == 4 {
		return raw[9] == 6
	}
	if raw[0]>>4 != 6 || len(raw) < 40 {
		return false
	}
	next, offset := raw[6], 40
	for i := 0; i < 16; i++ {
		switch next {
		case 6:
			return true
		case 0, 43, 60:
			if offset+2 > len(raw) {
				return false
			}
			size := (int(raw[offset+1]) + 1) * 8
			next, offset = raw[offset], offset+size
		case 51:
			if offset+2 > len(raw) {
				return false
			}
			size := (int(raw[offset+1]) + 2) * 4
			next, offset = raw[offset], offset+size
		case 44:
			if offset+8 > len(raw) {
				return false
			}
			// Extensions after a noninitial fragment require access-side cached
			// classification. Such UDP fragments remain valid packet payloads.
			if binary.BigEndian.Uint16(raw[offset+2:offset+4])&0xfff8 != 0 {
				return raw[offset] == 6
			}
			next, offset = raw[offset], offset+8
		default:
			return false
		}
		if offset > len(raw) {
			return false
		}
	}
	return false
}

const (
	TCPFin = 0x01
	TCPSyn = 0x02
	TCPRst = 0x04
	TCPPsh = 0x08
	TCPAck = 0x10
	TCPCwr = 0x80
)

// tcpOffset finds the TCP header of an unfragmented packet, or returns -1.
func tcpOffset(raw []byte) int {
	if len(raw) < 20 {
		return -1
	}
	if raw[0]>>4 == 4 {
		header := int(raw[0]&15) * 4
		if raw[9] != 6 || header < 20 || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 {
			return -1
		}
		return header
	}
	if raw[0]>>4 != 6 || len(raw) < 40 {
		return -1
	}
	next, offset := raw[6], 40
	for range 16 {
		switch next {
		case 6:
			return offset
		case 0, 43, 60:
			if offset+2 > len(raw) {
				return -1
			}
			next, offset = raw[offset], offset+(int(raw[offset+1])+1)*8
		case 51:
			if offset+2 > len(raw) {
				return -1
			}
			next, offset = raw[offset], offset+(int(raw[offset+1])+2)*4
		default:
			// Fragments and unknown extensions are not classified.
			return -1
		}
		if offset > len(raw) {
			return -1
		}
	}
	return -1
}

// TCPFlow returns the addresses, ports and flags of an unfragmented TCP packet.
func TCPFlow(raw []byte) (source, destination netip.AddrPort, flags byte, ok bool) {
	offset := tcpOffset(raw)
	if offset < 0 || offset+20 > len(raw) {
		return
	}
	var src, dst netip.Addr
	if raw[0]>>4 == 4 {
		src, dst = netip.AddrFrom4([4]byte(raw[12:16])), netip.AddrFrom4([4]byte(raw[16:20]))
	} else {
		src, dst = netip.AddrFrom16([16]byte(raw[8:24])), netip.AddrFrom16([16]byte(raw[24:40]))
	}
	tcp := raw[offset:]
	source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(tcp[0:2]))
	destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(tcp[2:4]))
	return source, destination, tcp[13], true
}

// SegmentTCP splits a TCP packet into segments carrying at most mss payload
// bytes, as a NIC performs TSO. Every segment gets complete IP and TCP
// checksums, so the input may carry a partial (offloaded) checksum.
func SegmentTCP(raw []byte, mss int, emit func([]byte) error) error {
	offset := tcpOffset(raw)
	if offset < 0 || offset+20 > len(raw) || mss <= 0 {
		return errors.New("invalid TCP segmentation input")
	}
	header := offset + int(raw[offset+12]>>4)*4
	if header < offset+20 || header > len(raw) {
		return errors.New("invalid TCP header")
	}
	payload := len(raw) - header
	count := max(1, (payload+mss-1)/mss)
	flags := raw[offset+13]
	sequence := binary.BigEndian.Uint32(raw[offset+4 : offset+8])
	v4 := raw[0]>>4 == 4
	for i := range count {
		start := header + i*mss
		end := min(start+mss, len(raw))
		out := make([]byte, header+end-start)
		copy(out, raw[:header])
		copy(out[header:], raw[start:end])
		tcp := out[offset:]
		binary.BigEndian.PutUint32(tcp[4:8], sequence+uint32(i*mss))
		segmentFlags := flags
		if i != count-1 {
			segmentFlags &^= TCPFin | TCPPsh
		}
		if i != 0 {
			segmentFlags &^= TCPCwr
		}
		tcp[13] = segmentFlags
		if v4 {
			binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
			binary.BigEndian.PutUint16(out[4:6], binary.BigEndian.Uint16(raw[4:6])+uint16(i))
			binary.BigEndian.PutUint16(out[10:12], 0)
			binary.BigEndian.PutUint16(out[10:12], ^Fold(Sum(out[:offset], 0)))
		} else {
			binary.BigEndian.PutUint16(out[4:6], uint16(len(out)-40))
		}
		binary.BigEndian.PutUint16(tcp[16:18], 0)
		pseudo := uint32(6) + uint32(len(tcp))
		if v4 {
			pseudo = Sum(out[12:20], pseudo)
		} else {
			pseudo = Sum(out[8:40], pseudo)
		}
		binary.BigEndian.PutUint16(tcp[16:18], ^Fold(Sum(tcp, pseudo)))
		if err := emit(out); err != nil {
			return err
		}
	}
	return nil
}

// TCPHeaderLength returns the IP and TCP header bytes before the TCP payload.
func TCPHeaderLength(raw []byte) (int, bool) {
	offset := tcpOffset(raw)
	if offset < 0 || offset+20 > len(raw) {
		return 0, false
	}
	header := offset + int(raw[offset+12]>>4)*4
	return header, header >= offset+20 && header <= len(raw)
}

// TCPSeq returns the sequence number of a validated TCP packet.
func TCPSeq(raw []byte) (uint32, bool) {
	offset := tcpOffset(raw)
	if offset < 0 || offset+8 > len(raw) {
		return 0, false
	}
	return binary.BigEndian.Uint32(raw[offset+4 : offset+8]), true
}

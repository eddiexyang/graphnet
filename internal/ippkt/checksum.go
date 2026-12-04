package ippkt

import "encoding/binary"

// Sum adds b to a running one's-complement sum. Chained parts must have even
// lengths, except the last.
func Sum(b []byte, initial uint32) uint32 {
	s := initial
	for len(b) >= 2 {
		s += uint32(binary.BigEndian.Uint16(b))
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

// Fold reduces a running sum to 16 bits.
func Fold(s uint32) uint16 {
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return uint16(s)
}

// Checksum is the Internet checksum of b (RFC 1071).
func Checksum(b []byte) uint16 { return ^Fold(Sum(b, 0)) }

// ICMPv6Checksum is the checksum of an ICMPv6 message msg between the
// 16-byte addresses src and dst.
func ICMPv6Checksum(src, dst, msg []byte) uint16 {
	var pseudo [8]byte
	binary.BigEndian.PutUint32(pseudo[0:4], uint32(len(msg)))
	pseudo[7] = 58
	return ^Fold(Sum(msg, Sum(pseudo[:], Sum(dst, Sum(src, 0)))))
}

// AdjustChecksum updates checksum for even-length old bytes replaced by new
// ones within the covered data (RFC 1624).
func AdjustChecksum(checksum uint16, old, new []byte) uint16 {
	s := uint32(^checksum)
	for i := 0; i+1 < len(old) && i+1 < len(new); i += 2 {
		s += ^uint32(binary.BigEndian.Uint16(old[i:])) & 0xffff
		s += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	return ^Fold(s)
}

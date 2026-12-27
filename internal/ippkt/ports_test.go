package ippkt

import (
	"encoding/binary"
	"testing"
)

// Ports finds the ports of TCP and UDP, also behind IPv6 extension headers
// and in a first fragment, and none in a later fragment or another protocol.
func TestPorts(t *testing.T) {
	v4 := func(protocol byte, fragment uint16) []byte {
		b := make([]byte, 28)
		b[0], b[9] = 0x45, protocol
		binary.BigEndian.PutUint16(b[2:4], 28)
		binary.BigEndian.PutUint16(b[6:8], fragment)
		binary.BigEndian.PutUint16(b[20:22], 40000)
		binary.BigEndian.PutUint16(b[22:24], 443)
		return b
	}
	v6 := func(chain ...byte) []byte {
		b := make([]byte, 40)
		b[0] = 0x60
		b[6] = chain[0]
		for i, next := range chain[1:] {
			ext := make([]byte, 8)
			ext[0] = next
			if chain[i] == 44 {
				// A fragment header: offset 0 unless the chain says 99.
				if next == 99 {
					ext[0] = 17
					binary.BigEndian.PutUint16(ext[2:4], 8<<3)
				}
			}
			b = append(b, ext...)
		}
		b = append(b, 0x9c, 0x40, 0x01, 0xbb, 0, 0, 0, 0)
		binary.BigEndian.PutUint16(b[4:6], uint16(len(b)-40))
		return b
	}
	for _, c := range []struct {
		name     string
		raw      []byte
		protocol uint8
		ok       bool
	}{
		{"tcp4", v4(6, 0), 6, true},
		{"udp4", v4(17, 0), 17, true},
		{"udp4 first fragment", v4(17, 0x2000), 17, true},
		{"udp4 later fragment", v4(17, 0x0010), 0, false},
		{"icmp4", v4(1, 0), 0, false},
		{"tcp6", v6(6), 6, true},
		{"udp6 behind hop-by-hop and routing", v6(0, 43, 17), 17, true},
		{"udp6 first fragment", v6(44, 17), 17, true},
		{"udp6 later fragment", v6(44, 99), 0, false},
		{"icmp6", v6(58), 0, false},
		{"short", []byte{0x45}, 0, false},
	} {
		protocol, source, destination, ok := Ports(c.raw)
		if ok != c.ok || protocol != c.protocol || ok && (source != 40000 || destination != 443) {
			t.Errorf("%s: %d %d→%d %v", c.name, protocol, source, destination, ok)
		}
	}
}

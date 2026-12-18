package wire

import "encoding/binary"

// Compact v1 is negotiated inside authenticated Noise parameters. Each
// transport has one profile. Unknown offers get a legacy response.
const (
	CompactUDP       byte = 1 | 4 | 8 // short datagrams, IP prefix, full counter heartbeat
	CompactTCP       byte = 2 | 4     // short stream frames, IP prefix
	MaxUDPIndex           = 1<<15 - 1
	MaxTCPIndex           = 1<<10 - 1
	CompactUDPHeader      = 5
	SyncUDPHeader         = 11
	SyncUDP          byte = 0x40
	CompactTCPHeader      = 3
)

func CompactParams(profile byte, index uint16) []byte {
	return []byte{1, profile, byte(index >> 8), byte(index)}
}

func CompactIndex(params []byte, profile byte) uint16 {
	if len(params) != 4 || params[0] != 1 || params[1] != profile {
		return 0
	}
	i := binary.BigEndian.Uint16(params[2:])
	if profile == CompactUDP && i <= MaxUDPIndex || profile == CompactTCP && i <= MaxTCPIndex {
		return i
	}
	return 0
}

func PutShortUDP(out []byte, index uint16, counter uint64) {
	binary.BigEndian.PutUint16(out, 0x8000|index)
	out[2] = byte(counter >> 16)
	binary.BigEndian.PutUint16(out[3:], uint16(counter))
}

func PutSyncUDP(out []byte, index uint16, counter uint64) {
	out[0] = SyncUDP
	binary.BigEndian.PutUint16(out[1:], index)
	binary.BigEndian.PutUint64(out[3:], counter)
}

// CompactDatagram returns header length zero on malformed or legacy frames.
func CompactDatagram(b []byte) (index uint16, counter uint64, header int) {
	if len(b) > CompactUDPHeader+TagSize && b[0]&0x80 != 0 {
		index = binary.BigEndian.Uint16(b) & MaxUDPIndex
		counter = uint64(b[2])<<16 | uint64(binary.BigEndian.Uint16(b[3:]))
		header = CompactUDPHeader
	} else if len(b) > SyncUDPHeader+TagSize && b[0] == SyncUDP {
		index = binary.BigEndian.Uint16(b[1:])
		counter = binary.BigEndian.Uint64(b[3:])
		header = SyncUDPHeader
	}
	if index == 0 || index > MaxUDPIndex || counter == ^uint64(0) || len(b) > header+MaxStreamBody {
		return 0, 0, 0
	}
	return
}

func PutShortTCP(out []byte, index uint16, size int) {
	v := uint32(index)<<14 | uint32(size)
	out[0] = byte(v >> 16)
	binary.BigEndian.PutUint16(out[1:], uint16(v))
}

// Three zero bytes escape a full legacy frame after the direction switch.
func ParseShortTCP(h []byte) (uint16, int, error) {
	if len(h) < 3 {
		return 0, 0, errFrame
	}
	i := binary.BigEndian.Uint16(h) >> 6
	n := int(binary.BigEndian.Uint16(h[1:]) & 0x3fff)
	if i == 0 && n == 0 {
		return 0, 0, nil
	}
	if i == 0 || n <= TagSize || n > MaxStreamBody {
		return 0, 0, errFrame
	}
	return i, n, nil
}

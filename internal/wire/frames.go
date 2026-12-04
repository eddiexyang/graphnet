package wire

import (
	"encoding/binary"
	"errors"
)

// UDP frames (§4.1). A datagram's first byte is its type:
//
//	Init  [0x01][suite][Noise message 1]
//	Resp  [0x02][receiver index 4][Noise message 2]
//	Data  [0x03][receiver index 4][counter low 4][ciphertext ‖ tag]
//
// The 9-byte Data header is the additional data of its seal.
const (
	UDPInit = 0x01
	UDPResp = 0x02
	UDPData = 0x03

	UDPRespHeaderSize = 5
	UDPDataHeaderSize = 9
	// MaxUDPFrame is a Data frame of the largest Link message.
	MaxUDPFrame = UDPDataHeaderSize + MaxPlaintext + TagSize
)

// TagSize is the AEAD tag that ends every sealed frame.
const TagSize = 16

var errFrame = errors.New("malformed frame")

func AppendUDPInit(dst []byte, suite byte, msg1 []byte) []byte {
	return append(append(dst, UDPInit, suite), msg1...)
}

func AppendUDPResp(dst []byte, receiver uint32, msg2 []byte) []byte {
	dst = binary.BigEndian.AppendUint32(append(dst, UDPResp), receiver)
	return append(dst, msg2...)
}

// PutUDPDataHeader writes a Data header into out[:UDPDataHeaderSize].
func PutUDPDataHeader(out []byte, receiver, counterLow uint32) {
	out[0] = UDPData
	binary.BigEndian.PutUint32(out[1:5], receiver)
	binary.BigEndian.PutUint32(out[5:9], counterLow)
}

// UDPReceiver returns the receiver index of a Resp or Data frame.
func UDPReceiver(frame []byte) (uint32, bool) {
	switch {
	case len(frame) > UDPRespHeaderSize && frame[0] == UDPResp,
		len(frame) > UDPDataHeaderSize+TagSize && frame[0] == UDPData:
		return binary.BigEndian.Uint32(frame[1:5]), true
	}
	return 0, false
}

// UDPCounterLow returns the low 32 bits of a Data frame's counter.
func UDPCounterLow(frame []byte) uint32 { return binary.BigEndian.Uint32(frame[5:9]) }

// Stream frames on TCP (§4.2): [index 4][body length 2][body]. On an index,
// the opener's first body is suite ‖ message 1, the second, the other way, is
// message 2, and later bodies are sealed Link messages whose additional data
// is the 6-byte header. On WebSocket (§4.3) a message is [index 4][body] and
// the additional data is the index.
const (
	StreamHeaderSize = 6
	WSHeaderSize     = 4
	// MaxStreamBody is a sealed Link message of MaxPlaintext bytes.
	MaxStreamBody = MaxPlaintext + TagSize
)

func PutStreamHeader(out []byte, index uint32, bodyLen int) {
	binary.BigEndian.PutUint32(out[0:4], index)
	binary.BigEndian.PutUint16(out[4:6], uint16(bodyLen))
}

// ParseStreamHeader returns a TCP frame header's index and body length.
func ParseStreamHeader(header []byte) (uint32, int, error) {
	index := binary.BigEndian.Uint32(header[0:4])
	size := int(binary.BigEndian.Uint16(header[4:6]))
	if index == 0 || size == 0 || size > MaxStreamBody {
		return 0, 0, errFrame
	}
	return index, size, nil
}

// Index rules on TCP and WS (§4.2, §4.3): the opener picks a non-zero index
// whose high bit is set exactly when its Ed25519 key sorts below the peer's,
// and never "GET ", which the listener reads as a WebSocket upgrade.
const (
	IndexHighBit = 1 << 31
	indexGET     = 0x47455420
)

// ValidStreamIndex reports whether an opener may use index; lowerKey is
// whether the opener's key sorts below the peer's.
func ValidStreamIndex(index uint32, lowerKey bool) bool {
	return index != 0 && index != indexGET && (index&IndexHighBit != 0) == lowerKey
}

// IsHTTP reports a TCP connection that starts with "GET ".
func IsHTTP(first4 []byte) bool { return binary.BigEndian.Uint32(first4) == indexGET }

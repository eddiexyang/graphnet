package wire

import (
	"encoding/binary"
	"errors"
)

// Overlay frame layout, 80-byte header followed by the payload:
//
//	0  'G' 'W'
//	2  version (1)
//	3  hop limit
//	4  payload length, big endian
//	6  kind
//	7  reserved, zero
//	8  network ID (16)
//	24 source Node ID (16)
//	40 destination Node ID (16)
//	56 epoch, flow, sequence (8 each)
const (
	OverlayVersion    = 1
	OverlayHeaderSize = 80
	MaxOverlayFrame   = OverlayHeaderSize + MaxIPPacket
	DefaultHopLimit   = 32

	// OverlayIP carries an IP packet.
	OverlayIP uint8 = 0
	// OverlaySessionReplay carries a resumable connection's replay record.
	OverlaySessionReplay uint8 = 1
)

var ErrHopLimit = errors.New("overlay hop limit exceeded")

// OverlayHeader is the decoded overlay header. Epoch, Flow and Sequence are
// carried but receivers do not use them.
type OverlayHeader struct {
	Kind                         uint8
	Network, Source, Destination [16]byte
	HopLimit                     uint8
	Epoch, Flow, Sequence        uint64
}

// AppendOverlay appends the frame for h and payload to dst. dst must not
// overlap payload.
func AppendOverlay(dst []byte, h OverlayHeader, payload []byte) ([]byte, error) {
	if len(payload) == 0 || len(payload) > MaxIPPacket {
		return nil, errors.New("invalid payload length")
	}
	if h.HopLimit == 0 {
		return nil, ErrHopLimit
	}
	if h.Kind > OverlaySessionReplay {
		return nil, errors.New("unsupported overlay kind")
	}
	if h.Network == [16]byte{} || h.Source == [16]byte{} || h.Destination == [16]byte{} {
		return nil, errors.New("zero ID is reserved")
	}
	offset := len(dst)
	dst = append(dst, make([]byte, OverlayHeaderSize+len(payload))...)
	out := dst[offset:]
	PutOverlayHeader(out, h.Network, h.Source, h.Destination, h.HopLimit, len(payload))
	out[6] = h.Kind
	binary.BigEndian.PutUint64(out[56:64], h.Epoch)
	binary.BigEndian.PutUint64(out[64:72], h.Flow)
	binary.BigEndian.PutUint64(out[72:80], h.Sequence)
	copy(out[OverlayHeaderSize:], payload)
	return dst, nil
}

// PutOverlayHeader writes an IP-kind header for payloadLen bytes into
// out[:OverlayHeaderSize], with zero Epoch, Flow and Sequence. Links use it to
// rebuild the header that the sender omitted.
func PutOverlayHeader(out []byte, network, source, destination [16]byte, hopLimit uint8, payloadLen int) {
	out = out[:OverlayHeaderSize]
	clear(out)
	out[0], out[1] = 'G', 'W'
	out[2] = OverlayVersion
	out[3] = hopLimit
	binary.BigEndian.PutUint16(out[4:6], uint16(payloadLen))
	copy(out[8:24], network[:])
	copy(out[24:40], source[:])
	copy(out[40:56], destination[:])
}

// ParseOverlay decodes frame. The returned payload references frame.
func ParseOverlay(frame []byte) (OverlayHeader, []byte, error) {
	var h OverlayHeader
	if len(frame) < OverlayHeaderSize || len(frame) > MaxOverlayFrame {
		return h, nil, errors.New("invalid frame length")
	}
	if frame[0] != 'G' || frame[1] != 'W' || frame[2] != OverlayVersion || frame[6] > OverlaySessionReplay || frame[7] != 0 {
		return h, nil, errors.New("unsupported overlay header")
	}
	if frame[3] == 0 {
		return h, nil, ErrHopLimit
	}
	size := int(binary.BigEndian.Uint16(frame[4:6]))
	if size == 0 || size != len(frame)-OverlayHeaderSize {
		return h, nil, errors.New("payload length mismatch")
	}
	h.Network = [16]byte(frame[8:24])
	h.Source = [16]byte(frame[24:40])
	h.Destination = [16]byte(frame[40:56])
	if h.Network == [16]byte{} || h.Source == [16]byte{} || h.Destination == [16]byte{} {
		return OverlayHeader{}, nil, errors.New("zero ID is reserved")
	}
	h.Kind = frame[6]
	h.HopLimit = frame[3]
	h.Epoch = binary.BigEndian.Uint64(frame[56:64])
	h.Flow = binary.BigEndian.Uint64(frame[64:72])
	h.Sequence = binary.BigEndian.Uint64(frame[72:80])
	return h, frame[OverlayHeaderSize:], nil
}

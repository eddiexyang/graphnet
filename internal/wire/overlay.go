package wire

import "errors"

// Overlay frame, the unit routed between Nodes, 50-byte header then payload:
//
//	0  kind
//	1  hop limit, never zero
//	2  network ID (16)
//	18 source Node ID (16)
//	34 destination Node ID (16)
//	50 payload, to the end of the frame
//
// A SessionReplay payload is [connection ID 16][generation 4].
const (
	OverlayHeaderSize = 50
	MaxOverlayFrame   = OverlayHeaderSize + MaxIPPacket
	DefaultHopLimit   = 32

	// OverlayIP carries an IP packet.
	OverlayIP uint8 = 0
	// OverlaySessionReplay asks the ingress of a resumable connection to
	// resend from a generation.
	OverlaySessionReplay uint8 = 1

	overlayKind        = 0
	overlayHop         = 1
	overlayNetwork     = 2
	overlaySource      = 18
	overlayDestination = 34
)

var ErrHopLimit = errors.New("overlay hop limit exceeded")

// OverlayHeader is the decoded overlay header.
type OverlayHeader struct {
	Kind                         uint8
	HopLimit                     uint8
	Network, Source, Destination [16]byte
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
	PutOverlayHeader(out, h)
	copy(out[OverlayHeaderSize:], payload)
	return dst, nil
}

// PutOverlayHeader writes h into out[:OverlayHeaderSize].
func PutOverlayHeader(out []byte, h OverlayHeader) {
	out = out[:OverlayHeaderSize]
	out[overlayKind] = h.Kind
	out[overlayHop] = h.HopLimit
	copy(out[overlayNetwork:overlaySource], h.Network[:])
	copy(out[overlaySource:overlayDestination], h.Source[:])
	copy(out[overlayDestination:OverlayHeaderSize], h.Destination[:])
}

// ParseOverlay decodes frame. The returned payload references frame.
func ParseOverlay(frame []byte) (OverlayHeader, []byte, error) {
	var h OverlayHeader
	if len(frame) <= OverlayHeaderSize || len(frame) > MaxOverlayFrame {
		return h, nil, errors.New("invalid frame length")
	}
	h.Kind, h.HopLimit = frame[overlayKind], frame[overlayHop]
	if h.Kind > OverlaySessionReplay {
		return OverlayHeader{}, nil, errors.New("unsupported overlay kind")
	}
	if h.HopLimit == 0 {
		return OverlayHeader{}, nil, ErrHopLimit
	}
	h.Network = [16]byte(frame[overlayNetwork:overlaySource])
	h.Source = [16]byte(frame[overlaySource:overlayDestination])
	h.Destination = [16]byte(frame[overlayDestination:OverlayHeaderSize])
	if h.Network == [16]byte{} || h.Source == [16]byte{} || h.Destination == [16]byte{} {
		return OverlayHeader{}, nil, errors.New("zero ID is reserved")
	}
	return h, frame[OverlayHeaderSize:], nil
}

// OverlayKind and OverlayHopLimit read a frame's header in place.
func OverlayKind(frame []byte) uint8     { return frame[overlayKind] }
func OverlayHopLimit(frame []byte) uint8 { return frame[overlayHop] }

// DecrementOverlayHop spends one hop of a frame in place.
func DecrementOverlayHop(frame []byte) { frame[overlayHop]-- }

// SetOverlayDestination rewrites a frame's destination in place.
func SetOverlayDestination(frame []byte, destination [16]byte) {
	copy(frame[overlayDestination:OverlayHeaderSize], destination[:])
}

// OverlayNetwork returns a frame's network ID.
func OverlayNetwork(frame []byte) [16]byte {
	return [16]byte(frame[overlayNetwork:overlaySource])
}

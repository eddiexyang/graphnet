// Package packet implements the bounded, transport-independent overlay wire format.
package packet

import (
	"encoding/binary"
	"encoding/hex"
	"errors"

	"github.com/eddiexyang/graphnet/internal/model"
)

const (
	Version    = 1
	HeaderSize = 80
	// MaxPayload holds an IP packet of the largest MTU.
	MaxPayload      = model.MaxMTU
	MaxFrame        = HeaderSize + MaxPayload
	DefaultHopLimit = 32

	KindIP            uint8 = 0
	KindSessionReplay uint8 = 1
)

var ErrHopLimit = errors.New("overlay hop limit exceeded")

// Header is authenticated together with the payload by the peer crypto layer.
// Sequence belongs to an encrypted session, not a virtual IP flow.
type Header struct {
	Kind        uint8
	Network     model.ID
	Source      model.ID
	Destination model.ID
	HopLimit    uint8
	Epoch       uint64
	Flow        uint64
	Sequence    uint64
}
type Packet struct {
	Header  Header
	Payload []byte
}

func (p Packet) MarshalBinary() ([]byte, error) { return p.AppendBinary(nil) }

// AppendBinary appends the wire frame to caller-owned storage. dst must not
// overlap Payload. Callers can reuse capacity without changing the wire format.
func (p Packet) AppendBinary(dst []byte) ([]byte, error) {
	if len(p.Payload) == 0 || len(p.Payload) > MaxPayload {
		return nil, errors.New("invalid payload length")
	}
	if p.Header.HopLimit == 0 {
		return nil, ErrHopLimit
	}
	if p.Header.Kind > KindSessionReplay {
		return nil, errors.New("unsupported packet kind")
	}
	offset := len(dst)
	dst = append(dst, make([]byte, HeaderSize+len(p.Payload))...)
	out := dst[offset:]
	out[0], out[1] = 'G', 'W'
	out[2] = Version
	out[3] = p.Header.HopLimit
	binary.BigEndian.PutUint16(out[4:6], uint16(len(p.Payload)))
	out[6] = p.Header.Kind
	// Byte 7 is reserved and must remain zero.
	for i, id := range []model.ID{p.Header.Network, p.Header.Source, p.Header.Destination} {
		if err := id.Validate(); err != nil {
			return nil, err
		}
		if _, err := hex.Decode(out[8+i*16:24+i*16], []byte(id)); err != nil {
			return nil, err
		}
	}
	binary.BigEndian.PutUint64(out[56:64], p.Header.Epoch)
	binary.BigEndian.PutUint64(out[64:72], p.Header.Flow)
	binary.BigEndian.PutUint64(out[72:80], p.Header.Sequence)
	copy(out[HeaderSize:], p.Payload)
	return dst, nil
}

// PutHeader writes a header for payloadLen bytes into out[:HeaderSize], with
// zero Epoch, Flow and Sequence, which receivers do not use. Links use
// it to rebuild the header that the sender omitted.
func PutHeader(out []byte, network, source, destination [16]byte, hopLimit uint8, payloadLen int) {
	out = out[:HeaderSize]
	clear(out)
	out[0], out[1] = 'G', 'W'
	out[2] = Version
	out[3] = hopLimit
	binary.BigEndian.PutUint16(out[4:6], uint16(payloadLen))
	copy(out[8:24], network[:])
	copy(out[24:40], source[:])
	copy(out[40:56], destination[:])
}

// View keeps wire IDs in their native fixed-width representation so configured
// forwarding tables can look them up without allocating hexadecimal strings.
// Payload references the caller's frame and must not outlive its ownership.
type View struct {
	Kind                         uint8
	Network, Source, Destination [16]byte
	HopLimit                     uint8
	Epoch, Flow, Sequence        uint64
	Payload                      []byte
}

func ParseView(frame []byte) (View, error) {
	var p View
	if len(frame) < HeaderSize || len(frame) > MaxFrame {
		return p, errors.New("invalid frame length")
	}
	if frame[0] != 'G' || frame[1] != 'W' || frame[2] != Version || frame[6] > KindSessionReplay || frame[7] != 0 {
		return p, errors.New("unsupported packet header")
	}
	if frame[3] == 0 {
		return p, ErrHopLimit
	}
	size := int(binary.BigEndian.Uint16(frame[4:6]))
	if size == 0 || size != len(frame)-HeaderSize {
		return p, errors.New("payload length mismatch")
	}
	ids := []*[16]byte{&p.Network, &p.Source, &p.Destination}
	for i, dest := range ids {
		raw := frame[8+i*16 : 24+i*16]
		// Fixed-width binary IDs encode to canonical lowercase hex by construction.
		// Only the reserved zero value needs validation on this receive path.
		if [16]byte(raw) == [16]byte{} {
			return View{}, errors.New("zero ID is reserved")
		}
		*dest = [16]byte(raw)
	}
	p.Kind = frame[6]
	p.HopLimit = frame[3]
	p.Epoch = binary.BigEndian.Uint64(frame[56:64])
	p.Flow = binary.BigEndian.Uint64(frame[64:72])
	p.Sequence = binary.BigEndian.Uint64(frame[72:80])
	p.Payload = frame[HeaderSize:]
	return p, nil
}

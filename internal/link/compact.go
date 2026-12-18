package link

import (
	"errors"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/wire"
)

func compactOffer(conn carrier.Conn) []byte {
	switch d := conn.(type) {
	case *carrier.Datagram:
		if i := d.ReserveCompact(); i != 0 {
			return wire.CompactParams(wire.CompactUDP, i)
		}
	case *carrier.StreamLink:
		if i := d.ReserveCompact(); i != 0 {
			return wire.CompactParams(wire.CompactTCP, i)
		}
	}
	return nil
}

// answerCompact runs after Noise has authenticated and authorized the peer.
// No parameters is the v0.2.7 response and keeps the original framing.
func answerCompact(conn carrier.Conn, offer []byte) ([]byte, uint16) {
	switch d := conn.(type) {
	case *carrier.Datagram:
		if i := wire.CompactIndex(offer, wire.CompactUDP); i != 0 {
			if local := d.ReserveCompact(); local != 0 {
				return wire.CompactParams(wire.CompactUDP, local), i
			}
		}
	case *carrier.StreamLink:
		if i := wire.CompactIndex(offer, wire.CompactTCP); i != 0 && d.EnableCompact(i) {
			return offer, i
		}
	}
	return nil, 0
}

func confirmCompact(conn carrier.Conn, offer, reply []byte) (uint16, error) {
	if len(reply) == 0 {
		if d, ok := conn.(*carrier.Datagram); ok {
			d.ReleaseCompact()
		}
		return 0, nil
	}
	if len(offer) != 0 {
		switch d := conn.(type) {
		case *carrier.Datagram:
			if i := wire.CompactIndex(reply, wire.CompactUDP); i != 0 {
				return i, nil
			}
		case *carrier.StreamLink:
			if i := wire.CompactIndex(reply, wire.CompactTCP); i != 0 && i == wire.CompactIndex(offer, wire.CompactTCP) && d.EnableCompact(i) {
				return i, nil
			}
		}
	}
	return 0, errors.New("invalid compact framing response")
}

func (c *NoiseChannel) headerSize(payload []byte) int {
	if c.short == 0 {
		return c.framing.header()
	}
	if c.framing == streamFraming {
		return wire.CompactTCPHeader
	}
	if payload[0] == wire.MsgPing || payload[0] == wire.MsgPong {
		return wire.SyncUDPHeader
	}
	return wire.CompactUDPHeader
}

// restoreIP uses the last byte of the already authenticated header as
// headroom. Open decrypts the body in place.
func restoreIP(frame, plain []byte, header int) ([]byte, error) {
	if len(plain) == 0 || plain[0] < wire.CompactIP {
		return plain, nil
	}
	if plain[0] == wire.CompactIP || len(plain) < 2 {
		return nil, errors.New("invalid compact IP prefix")
	}
	plain[0] &= 0x7f
	frame[header-1] = wire.MsgIP
	return frame[header-1 : header+len(plain)], nil
}

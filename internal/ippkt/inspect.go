package ippkt

import (
	"encoding/binary"
	"errors"
	"hash/fnv"
	"net/netip"
)

type IPInfo struct {
	Source, Destination netip.Addr
	Flow                uint64
}

// InspectIP validates base IP lengths and hashes a stable flow key. Fragmented
// packets use an address/protocol key so all fragments follow the same path.
// IPv6 extension chains use the base next-header key until ECMP is enabled.
func InspectIP(raw []byte) (IPInfo, error) {
	return inspectIP(raw, true)
}

// InspectAddresses performs the same IP validation without recomputing a flow
// hash. Peer receive admission does not use that hash.
func InspectAddresses(raw []byte) (IPInfo, error) {
	return inspectIP(raw, false)
}

func inspectIP(raw []byte, flow bool) (IPInfo, error) {
	var info IPInfo
	if len(raw) < 1 {
		return info, errors.New("empty IP packet")
	}
	h := fnv.New64a()
	var protocol byte
	var offset int
	var fragmented bool
	switch raw[0] >> 4 {
	case 4:
		if len(raw) < 20 {
			return info, errors.New("truncated IPv4 header")
		}
		offset = int(raw[0]&15) * 4
		if offset < 20 || offset > len(raw) || int(binary.BigEndian.Uint16(raw[2:4])) != len(raw) {
			return info, errors.New("invalid IPv4 length")
		}
		info.Source = netip.AddrFrom4([4]byte(raw[12:16]))
		info.Destination = netip.AddrFrom4([4]byte(raw[16:20]))
		protocol = raw[9]
		fragmented = binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0
		if flow {
			h.Write(raw[12:20])
		}
	case 6:
		if len(raw) < 40 || int(binary.BigEndian.Uint16(raw[4:6]))+40 != len(raw) {
			return info, errors.New("invalid IPv6 length")
		}
		info.Source = netip.AddrFrom16([16]byte(raw[8:24]))
		info.Destination = netip.AddrFrom16([16]byte(raw[24:40]))
		protocol = raw[6]
		offset = 40
		if flow {
			h.Write(raw[8:40])
		}
	default:
		return info, errors.New("unsupported IP version")
	}
	if !flow {
		return info, nil
	}
	h.Write([]byte{protocol})
	if !fragmented && (protocol == 6 || protocol == 17) && len(raw) >= offset+4 {
		h.Write(raw[offset : offset+4])
	}
	info.Flow = h.Sum64()
	return info, nil
}

// TCPFlowHash is the Flow InspectIP computes for an unfragmented TCP packet
// from source to destination, so streams follow their packets' paths.
func TCPFlowHash(source, destination netip.AddrPort) uint64 {
	h := fnv.New64a()
	if source.Addr().Is4() {
		a, b := source.Addr().As4(), destination.Addr().As4()
		h.Write(a[:])
		h.Write(b[:])
	} else {
		a, b := source.Addr().As16(), destination.Addr().As16()
		h.Write(a[:])
		h.Write(b[:])
	}
	var tail [5]byte
	tail[0] = 6
	binary.BigEndian.PutUint16(tail[1:3], source.Port())
	binary.BigEndian.PutUint16(tail[3:5], destination.Port())
	h.Write(tail[:])
	return h.Sum64()
}

// Ports returns the protocol and the ports of a TCP or UDP packet, or of the
// first fragment of one; ok is false for any other packet.
func Ports(raw []byte) (protocol uint8, source, destination uint16, ok bool) {
	if len(raw) < 20 {
		return
	}
	var offset int
	switch raw[0] >> 4 {
	case 4:
		offset = int(raw[0]&15) * 4
		protocol = raw[9]
		if offset < 20 || binary.BigEndian.Uint16(raw[6:8])&0x1fff != 0 {
			return 0, 0, 0, false
		}
	case 6:
		if len(raw) < 40 {
			return
		}
		protocol, offset = raw[6], 40
	walk:
		for range 16 {
			switch protocol {
			case 0, 43, 60, 51:
				if offset+2 > len(raw) {
					return 0, 0, 0, false
				}
				length := (int(raw[offset+1]) + 1) * 8
				if protocol == 51 {
					length = (int(raw[offset+1]) + 2) * 4
				}
				protocol, offset = raw[offset], offset+length
			case 44:
				// A later fragment carries no ports.
				if offset+8 > len(raw) || binary.BigEndian.Uint16(raw[offset+2:offset+4])&^7 != 0 {
					return 0, 0, 0, false
				}
				protocol, offset = raw[offset], offset+8
			default:
				break walk
			}
		}
	default:
		return
	}
	if protocol != 6 && protocol != 17 || offset+4 > len(raw) {
		return 0, 0, 0, false
	}
	return protocol, binary.BigEndian.Uint16(raw[offset : offset+2]), binary.BigEndian.Uint16(raw[offset+2 : offset+4]), true
}

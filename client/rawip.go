package client

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/ippkt"
)

const (
	rawIPNATTTL        = 60 * time.Second
	rawIPNATMaxEntries = 2048
)

type rawICMPKey struct {
	ipv6 bool
	id   uint16
	seq  uint16
}

type rawProtoKey struct {
	proto  uint8
	remote netip.Addr
}

type rawNATEntry struct {
	clientSrc netip.Addr
	updated   time.Time
	reply     func([]byte) // nil: the client's handler
}

type rawIPRelay struct {
	handler atomic.Pointer[func([]byte)]

	mu        sync.Mutex
	icmpMap   map[rawICMPKey]rawNATEntry
	protoMap  map[rawProtoKey]rawNATEntry
	lastPrune time.Time
}

func newRawIPRelay() *rawIPRelay {
	return &rawIPRelay{
		icmpMap:  make(map[rawICMPKey]rawNATEntry),
		protoMap: make(map[rawProtoKey]rawNATEntry),
	}
}

func (r *rawIPRelay) setHandler(fn func([]byte)) {
	if fn == nil {
		r.handler.Store(nil)
		return
	}
	r.handler.Store(&fn)
}

func (r *rawIPRelay) recordOutbound(pkt []byte, clientSrc, dst netip.Addr, reply func([]byte)) {
	proto, upperOff, ok := ipUpperInfo(pkt)
	if !ok {
		return
	}
	now := time.Now()
	entry := rawNATEntry{clientSrc: clientSrc, updated: now, reply: reply}
	r.mu.Lock()
	defer r.mu.Unlock()
	if now.Sub(r.lastPrune) > 15*time.Second || len(r.icmpMap) >= rawIPNATMaxEntries || len(r.protoMap) >= rawIPNATMaxEntries {
		r.pruneLocked(now)
	}
	if !clientSrc.Is6() && proto == 1 && len(pkt) >= upperOff+8 && pkt[upperOff] == 8 {
		key := rawICMPKey{
			ipv6: false,
			id:   binary.BigEndian.Uint16(pkt[upperOff+4 : upperOff+6]),
			seq:  binary.BigEndian.Uint16(pkt[upperOff+6 : upperOff+8]),
		}
		r.icmpMap[key] = entry
		return
	}
	if clientSrc.Is6() && proto == 58 && len(pkt) >= upperOff+8 && pkt[upperOff] == 128 {
		key := rawICMPKey{
			ipv6: true,
			id:   binary.BigEndian.Uint16(pkt[upperOff+4 : upperOff+6]),
			seq:  binary.BigEndian.Uint16(pkt[upperOff+6 : upperOff+8]),
		}
		r.icmpMap[key] = entry
		return
	}
	r.protoMap[rawProtoKey{proto: proto, remote: dst}] = entry
}

func (r *rawIPRelay) pruneLocked(now time.Time) {
	r.lastPrune = now
	for k, v := range r.icmpMap {
		if now.Sub(v.updated) > rawIPNATTTL {
			delete(r.icmpMap, k)
		}
	}
	for k, v := range r.protoMap {
		if now.Sub(v.updated) > rawIPNATTTL {
			delete(r.protoMap, k)
		}
	}
	for len(r.icmpMap) >= rawIPNATMaxEntries {
		for k := range r.icmpMap {
			delete(r.icmpMap, k)
			break
		}
	}
	for len(r.protoMap) >= rawIPNATMaxEntries {
		for k := range r.protoMap {
			delete(r.protoMap, k)
			break
		}
	}
}

func (r *rawIPRelay) lookupInbound(pkt []byte, local netip.Addr) (rawNATEntry, bool) {
	proto, upperOff, ok := ipUpperInfo(pkt)
	if !ok {
		return rawNATEntry{}, false
	}
	is6 := pkt[0]>>4 == 6
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()

	if !is6 && proto == 1 && len(pkt) >= upperOff+8 {
		icmpType := pkt[upperOff]
		if icmpType == 0 { // Echo Reply
			key := rawICMPKey{
				ipv6: false,
				id:   binary.BigEndian.Uint16(pkt[upperOff+4 : upperOff+6]),
				seq:  binary.BigEndian.Uint16(pkt[upperOff+6 : upperOff+8]),
			}
			if e, found := r.icmpMap[key]; found && now.Sub(e.updated) <= rawIPNATTTL {
				return e, true
			}
		} else if isICMPv4Error(icmpType) {
			if src, found := r.lookupQuotedV4Locked(pkt[upperOff+8:], now); found {
				return src, true
			}
		}
	}
	if is6 && proto == 58 && len(pkt) >= upperOff+8 {
		icmpType := pkt[upperOff]
		if icmpType == 129 { // Echo Reply
			key := rawICMPKey{
				ipv6: true,
				id:   binary.BigEndian.Uint16(pkt[upperOff+4 : upperOff+6]),
				seq:  binary.BigEndian.Uint16(pkt[upperOff+6 : upperOff+8]),
			}
			if e, found := r.icmpMap[key]; found && now.Sub(e.updated) <= rawIPNATTTL {
				return e, true
			}
		} else if isICMPv6Error(icmpType) {
			if src, found := r.lookupQuotedV6Locked(pkt[upperOff+8:], now); found {
				return src, true
			}
		}
	}
	if srcIP, _, ok := ipAddresses(pkt); ok {
		if e, found := r.protoMap[rawProtoKey{proto: proto, remote: srcIP}]; found && now.Sub(e.updated) <= rawIPNATTTL {
			return e, true
		}
	}
	return rawNATEntry{}, false
}

func (r *rawIPRelay) lookupQuotedV4Locked(inner []byte, now time.Time) (rawNATEntry, bool) {
	if len(inner) < 20 || inner[0]>>4 != 4 {
		return rawNATEntry{}, false
	}
	ihl := int(inner[0]&0x0f) * 4
	if ihl < 20 || len(inner) < ihl {
		return rawNATEntry{}, false
	}
	proto := inner[9]
	dst := netip.AddrFrom4([4]byte(inner[16:20]))
	if proto == 1 && len(inner) >= ihl+8 && inner[ihl] == 8 {
		key := rawICMPKey{
			ipv6: false,
			id:   binary.BigEndian.Uint16(inner[ihl+4 : ihl+6]),
			seq:  binary.BigEndian.Uint16(inner[ihl+6 : ihl+8]),
		}
		if e, found := r.icmpMap[key]; found && now.Sub(e.updated) <= rawIPNATTTL {
			return e, true
		}
	}
	if e, found := r.protoMap[rawProtoKey{proto: proto, remote: dst}]; found && now.Sub(e.updated) <= rawIPNATTTL {
		return e, true
	}
	return rawNATEntry{}, false
}

func (r *rawIPRelay) lookupQuotedV6Locked(inner []byte, now time.Time) (rawNATEntry, bool) {
	if len(inner) < 40 || inner[0]>>4 != 6 {
		return rawNATEntry{}, false
	}
	proto, upperOff, ok := ipUpperInfo(inner)
	if !ok {
		return rawNATEntry{}, false
	}
	dst := netip.AddrFrom16([16]byte(inner[24:40]))
	if proto == 58 && len(inner) >= upperOff+8 && inner[upperOff] == 128 {
		key := rawICMPKey{
			ipv6: true,
			id:   binary.BigEndian.Uint16(inner[upperOff+4 : upperOff+6]),
			seq:  binary.BigEndian.Uint16(inner[upperOff+6 : upperOff+8]),
		}
		if e, found := r.icmpMap[key]; found && now.Sub(e.updated) <= rawIPNATTTL {
			return e, true
		}
	}
	if e, found := r.protoMap[rawProtoKey{proto: proto, remote: dst}]; found && now.Sub(e.updated) <= rawIPNATTTL {
		return e, true
	}
	return rawNATEntry{}, false
}

func (r *rawIPRelay) deliver(local netip.Addr, raw []byte) bool {
	entry, ok := r.lookupInbound(raw, local)
	if !ok {
		return false
	}
	reply := entry.reply
	if reply == nil {
		fnPtr := r.handler.Load()
		if fnPtr == nil {
			return false
		}
		reply = *fnPtr
	}
	out := append([]byte(nil), raw...)
	if !rewriteInboundPacket(out, local, entry.clientSrc) {
		return false
	}
	reply(out)
	return true
}

// SetIPHandler registers a callback for replies to packets sent with
// WriteIP. ForwardIP takes a reply function of its own for each packet.
func (c *Client) SetIPHandler(handler func(packet []byte)) {
	c.rawIP.setHandler(handler)
}

// WriteIP forwards a packet as ForwardIP does; replies go to the handler of
// SetIPHandler.
func (c *Client) WriteIP(ctx context.Context, raw []byte) error {
	return c.ForwardIP(ctx, raw, nil)
}

// ForwardIP forwards a raw L3 IPv4/IPv6 packet through the GraphNet network
// that routes its destination. The packet's source IP is rewritten to this
// client node's overlay address; replies, with their destination restored,
// go to reply (nil: the handler of SetIPHandler). TCP, UDP and ICMP echo get
// a session of their own per flow, bound to the Network and to reply, so any
// number of senders and flows share the address; their TCP is never
// terminated. A TCP segment of no session, a late packet, returns
// ErrNoSession.
func (c *Client) ForwardIP(ctx context.Context, raw []byte, reply func([]byte)) error {
	src, dst, ok := ipAddresses(raw)
	if !ok {
		return errors.New("graphnet: invalid IP packet")
	}
	network, n, err := c.routePacket(ctx, dst)
	if err != nil {
		return err
	}
	local := n.address()
	if local.Is4() != dst.Is4() || local.Is4() != src.Is4() {
		return fmt.Errorf("%w: %s is not in the network's address family", ErrUnreachable, dst)
	}
	pkt := append([]byte(nil), raw...)
	if session, err := c.nat.outbound(pkt, n, network, local, reply, time.Now()); session {
		if err != nil {
			return err
		}
		return c.runtime.SendAccessIP(ctx, network, pkt)
	}
	if !rewriteOutboundPacket(pkt, src, local) {
		return errors.New("graphnet: malformed IP packet")
	}
	c.rawIP.recordOutbound(pkt, src, dst, reply)
	return c.runtime.SendIP(ctx, network, pkt)
}

// ForgetIP ends the packet session of one flow: proto 6 or 17 with source
// and destination address and port, or 1 or 58 with the ICMP echo
// identifier as the source port and destination port 0. Late packets of the
// session are dropped; the next opening packet starts a new session.
func (c *Client) ForgetIP(proto uint8, source, destination netip.AddrPort) {
	c.nat.forget(natFlow{proto, source, destination})
}

func ipUpperProtocol(p []byte) (uint8, bool) {
	proto, _, ok := ipUpperInfo(p)
	return proto, ok
}

func ipUpperInfo(p []byte) (proto uint8, upperOff int, ok bool) {
	if len(p) < 1 {
		return 0, 0, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return 0, 0, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return 0, 0, false
		}
		return p[9], ihl, true
	case 6:
		if len(p) < 40 {
			return 0, 0, false
		}
		next := p[6]
		off := 40
		for range 8 {
			switch next {
			case 0, 43, 60: // Hop-by-Hop, Routing, Destination Options
				if len(p) < off+2 {
					return 0, 0, false
				}
				extLen := (int(p[off+1]) + 1) * 8
				if len(p) < off+extLen {
					return 0, 0, false
				}
				next = p[off]
				off += extLen
			case 44: // Fragment header (8 bytes)
				if len(p) < off+8 {
					return 0, 0, false
				}
				next = p[off]
				fragOff := binary.BigEndian.Uint16(p[off+2:off+4]) & 0xfff8
				off += 8
				if fragOff != 0 {
					return next, off, true
				}
			default:
				return next, off, true
			}
		}
		return next, off, true
	default:
		return 0, 0, false
	}
}

func ipAddresses(p []byte) (src, dst netip.Addr, ok bool) {
	if len(p) < 1 {
		return netip.Addr{}, netip.Addr{}, false
	}
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return netip.Addr{}, netip.Addr{}, false
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return netip.Addr{}, netip.Addr{}, false
		}
		return netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20])), true
	case 6:
		if len(p) < 40 {
			return netip.Addr{}, netip.Addr{}, false
		}
		return netip.AddrFrom16([16]byte(p[8:24])), netip.AddrFrom16([16]byte(p[24:40])), true
	default:
		return netip.Addr{}, netip.Addr{}, false
	}
}

func isICMPv4Error(t uint8) bool {
	return t == 3 || t == 4 || t == 5 || t == 11 || t == 12
}

func isICMPv6Error(t uint8) bool {
	return t == 1 || t == 2 || t == 3 || t == 4
}

func rewriteOutboundPacket(pkt []byte, oldSrc, newSrc netip.Addr) bool {
	if oldSrc == newSrc {
		return true
	}
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return false
		}
		copy(pkt[12:16], newSrc.AsSlice())
		pkt[10], pkt[11] = 0, 0
		binary.BigEndian.PutUint16(pkt[10:12], ippkt.Checksum(pkt[:ihl]))
		return true
	case 6:
		if len(pkt) < 40 {
			return false
		}
		proto, upperOff, ok := ipUpperInfo(pkt)
		if !ok {
			return false
		}
		copy(pkt[8:24], newSrc.AsSlice())
		if proto == 58 && len(pkt) >= upperOff+4 {
			pkt[upperOff+2], pkt[upperOff+3] = 0, 0
			binary.BigEndian.PutUint16(pkt[upperOff+2:upperOff+4], ippkt.ICMPv6Checksum(pkt[8:24], pkt[24:40], pkt[upperOff:]))
		}
		return true
	default:
		return false
	}
}

func rewriteInboundPacket(pkt []byte, local, clientSrc netip.Addr) bool {
	if local == clientSrc {
		return true
	}
	switch pkt[0] >> 4 {
	case 4:
		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || len(pkt) < ihl {
			return false
		}
		copy(pkt[16:20], clientSrc.AsSlice())
		pkt[10], pkt[11] = 0, 0
		binary.BigEndian.PutUint16(pkt[10:12], ippkt.Checksum(pkt[:ihl]))
		if pkt[9] == 1 && len(pkt) >= ihl+8 && isICMPv4Error(pkt[ihl]) {
			inner := pkt[ihl+8:]
			if len(inner) >= 20 && inner[0]>>4 == 4 {
				innerIHL := int(inner[0]&0x0f) * 4
				if innerIHL >= 20 && len(inner) >= innerIHL && netip.AddrFrom4([4]byte(inner[12:16])) == local {
					copy(inner[12:16], clientSrc.AsSlice())
					inner[10], inner[11] = 0, 0
					binary.BigEndian.PutUint16(inner[10:12], ippkt.Checksum(inner[:innerIHL]))
					pkt[ihl+2], pkt[ihl+3] = 0, 0
					binary.BigEndian.PutUint16(pkt[ihl+2:ihl+4], ippkt.Checksum(pkt[ihl:]))
				}
			}
		}
		return true
	case 6:
		if len(pkt) < 40 {
			return false
		}
		proto, upperOff, ok := ipUpperInfo(pkt)
		if !ok {
			return false
		}
		copy(pkt[24:40], clientSrc.AsSlice())
		if proto == 58 && len(pkt) >= upperOff+8 {
			if isICMPv6Error(pkt[upperOff]) {
				inner := pkt[upperOff+8:]
				if len(inner) >= 40 && inner[0]>>4 == 6 && netip.AddrFrom16([16]byte(inner[8:24])) == local {
					copy(inner[8:24], clientSrc.AsSlice())
					if innerProto, innerOff, innerOK := ipUpperInfo(inner); innerOK && innerProto == 58 && len(inner) >= innerOff+4 {
						oldCsum := binary.BigEndian.Uint16(inner[innerOff+2 : innerOff+4])
						newCsum := ippkt.AdjustChecksum(oldCsum, local.AsSlice(), clientSrc.AsSlice())
						binary.BigEndian.PutUint16(inner[innerOff+2:innerOff+4], newCsum)
					}
				}
			}
			pkt[upperOff+2], pkt[upperOff+3] = 0, 0
			binary.BigEndian.PutUint16(pkt[upperOff+2:upperOff+4], ippkt.ICMPv6Checksum(pkt[8:24], pkt[24:40], pkt[upperOff:]))
		}
		return true
	default:
		return false
	}
}

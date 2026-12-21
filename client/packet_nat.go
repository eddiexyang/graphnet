package client

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/model"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Packet sessions carry TCP, UDP and ICMP echo that the embedding application
// forwards with ForwardIP: the client translates each session's source to its
// own overlay address and a port of its own, and translates replies back.
// Nothing terminates the TCP: the far end sees the application's own SYN,
// options and sequence numbers. A Network with the TCP proxy carries the
// session's packets in a stream exactly as it carries a TUN device's.
//
// A session is one flow: protocol, application source and destination (for
// ICMP echo, the identifier is the source port and the destination port is
// zero). It is bound to the Network that carried its first packet and to the
// reply function given with it. A reply reaches the session only when it
// comes from the session's destination to the session's port.
//
// Session states and their idle timeouts:
//
//	opening     TCP, only the opening SYN seen         60s
//	open        TCP after the handshake                 24h
//	closing     TCP, a FIN seen                          5m
//	datagram    UDP                                      5m
//	echo        ICMP echo                               30s
//	retired     closed, reset, expired or forgotten     30s
//
// Inputs and transitions, for TCP:
//
//	SYN, no session                      new session, opening
//	SYN, opening, same sequence number   retransmission, same session
//	SYN, other sequence or later state   old session retires, new session
//	other segment, no session            late packet, dropped
//	RST either way, or Forget            retired
//
// A retired session leaves the flow table at once, so a new SYN of the flow
// opens a new session at once. It keeps its port for natRetiredHold, and the
// port only drops late replies of the old session, so they never reach the
// netstack or a new session.
const (
	natOpeningIdle  = 60 * time.Second
	natOpenIdle     = 24 * time.Hour
	natClosingIdle  = 5 * time.Minute
	natDatagramIdle = 5 * time.Minute
	natEchoIdle     = 30 * time.Second
	natRetiredHold  = 30 * time.Second
	natFragmentIdle = 30 * time.Second
	natSweep        = 5 * time.Second
	natMaxSessions  = 1 << 16
	natMaxFragments = 4096
)

type natState uint8

const (
	natOpening natState = iota
	natOpen
	natClosing
	natDatagram
	natEcho
	natRetired
)

func (s natState) idle() time.Duration {
	switch s {
	case natOpening:
		return natOpeningIdle
	case natOpen:
		return natOpenIdle
	case natClosing:
		return natClosingIdle
	case natDatagram:
		return natDatagramIdle
	case natEcho:
		return natEchoIdle
	default:
		return natRetiredHold
	}
}

// natFlow is the application side of a session.
type natFlow struct {
	proto    uint8
	src, dst netip.AddrPort
}

type natPort struct {
	n     *netstack
	proto uint8
	port  uint16
}

// natFragment identifies the fragments of one datagram.
type natFragment struct {
	proto    uint8
	src, dst netip.Addr
	id       uint32
}

type natFragmentEntry struct {
	session *natSession
	seen    time.Time
}

type natSession struct {
	flow    natFlow
	n       *netstack
	network model.ID
	port    uint16
	release func()
	reply   func([]byte)
	state   natState
	syn     uint32 // the opening SYN's sequence number
	seen    time.Time
}

var (
	errNATFull = errors.New("graphnet: too many packet sessions")
	// ErrNoSession reports a TCP segment that opens no session and belongs
	// to none: a late packet of a session that ended. It is dropped.
	ErrNoSession = errors.New("graphnet: no packet session for the segment")
)

type packetNAT struct {
	mu       sync.Mutex
	sessions map[natFlow]*natSession
	ports    map[natPort]*natSession
	fragOut  map[natFragment]natFragmentEntry
	fragIn   map[natFragment]natFragmentEntry
	tcp      atomic.Int64 // live TCP sessions; zero skips stack output checks
}

func newPacketNAT() *packetNAT {
	return &packetNAT{
		sessions: map[natFlow]*natSession{},
		ports:    map[natPort]*natSession{},
		fragOut:  map[natFragment]natFragmentEntry{},
		fragIn:   map[natFragment]natFragmentEntry{},
	}
}

// fragmentOf reports whether p is a fragment, whether it is the first one
// (which carries the transport header) and the datagram identification.
func fragmentOf(p []byte) (fragment, first bool, id uint32) {
	if p[0]>>4 == 4 {
		flags := binary.BigEndian.Uint16(p[6:8])
		if flags&0x3fff == 0 {
			return false, false, 0
		}
		return true, flags&0x1fff == 0, uint32(binary.BigEndian.Uint16(p[4:6]))
	}
	next, off := p[6], 40
	for range 8 {
		switch next {
		case 0, 43, 60:
			if len(p) < off+2 {
				return false, false, 0
			}
			next, off = p[off], off+(int(p[off+1])+1)*8
		case 44:
			if len(p) < off+8 {
				return false, false, 0
			}
			return true, binary.BigEndian.Uint16(p[off+2:off+4])&0xfff8 == 0, binary.BigEndian.Uint32(p[off+4 : off+8])
		default:
			return false, false, 0
		}
	}
	return false, false, 0
}

// sessionFlow reads the flow of a session packet. For a reply (outbound
// false) src is the far end and dst the overlay address.
func sessionFlow(p []byte, off int, proto uint8, outbound bool) (natFlow, bool) {
	src, dst, ok := ipAddresses(p)
	if !ok {
		return natFlow{}, false
	}
	switch proto {
	case 6, 17:
		need := 8
		if proto == 6 {
			need = 20
		}
		if len(p) < off+need {
			return natFlow{}, false
		}
		return natFlow{proto, netip.AddrPortFrom(src, binary.BigEndian.Uint16(p[off:])), netip.AddrPortFrom(dst, binary.BigEndian.Uint16(p[off+2:]))}, true
	case 1, 58:
		if len(p) < off+8 {
			return natFlow{}, false
		}
		request, reply := uint8(8), uint8(0)
		if proto == 58 {
			request, reply = 128, 129
		}
		if outbound && p[off] != request || !outbound && p[off] != reply {
			return natFlow{}, false
		}
		id := binary.BigEndian.Uint16(p[off+4:])
		if outbound {
			return natFlow{proto, netip.AddrPortFrom(src, id), netip.AddrPortFrom(dst, 0)}, true
		}
		return natFlow{proto, netip.AddrPortFrom(src, 0), netip.AddrPortFrom(dst, id)}, true
	}
	return natFlow{}, false
}

// outbound maps a packet from the application and rewrites its source. It
// reports false when the packet is no packet-session protocol.
func (t *packetNAT) outbound(pkt []byte, n *netstack, network model.ID, local netip.Addr, reply func([]byte), now time.Time) (bool, error) {
	proto, off, ok := ipUpperInfo(pkt)
	if !ok {
		return false, nil
	}
	fragment, first, id := fragmentOf(pkt)
	if fragment && !first {
		src, dst, _ := ipAddresses(pkt)
		key := natFragment{proto, src, dst, id}
		t.mu.Lock()
		entry, found := t.fragOut[key]
		if found {
			entry.seen = now
			t.fragOut[key] = entry
			entry.session.seen = now
		}
		t.mu.Unlock()
		if !found {
			if proto == 6 || proto == 17 {
				// Its first fragment opened no session: nothing could
				// translate the datagram's ports.
				return true, ErrNoSession
			}
			return false, nil
		}
		setSource(pkt, local)
		return true, nil
	}
	flow, ok := sessionFlow(pkt, off, proto, true)
	if !ok {
		return false, nil
	}
	var flags byte
	var seq uint32
	if proto == 6 {
		flags = pkt[off+13]
		seq = binary.BigEndian.Uint32(pkt[off+4:])
	}
	opening := proto == 6 && flags&(ippkt.TCPSyn|ippkt.TCPAck) == ippkt.TCPSyn
	t.mu.Lock()
	s := t.sessions[flow]
	if s != nil {
		switch {
		case s.n != n || s.network != network:
			// The flow moved to another Network: its old session cannot
			// carry it on.
			t.retireLocked(s, now)
			s = nil
		case opening && !(s.state == natOpening && s.syn == seq):
			// A new connection reusing the flow; a retransmitted SYN keeps
			// its session.
			t.retireLocked(s, now)
			s = nil
		}
	}
	if s == nil {
		if proto == 6 && !opening {
			t.mu.Unlock()
			return true, ErrNoSession
		}
		if len(t.sessions) >= natMaxSessions {
			t.mu.Unlock()
			return true, errNATFull
		}
		allocated, release, err := n.allocPort()
		if err != nil {
			t.mu.Unlock()
			return true, err
		}
		s = &natSession{flow: flow, n: n, network: network, port: allocated, release: release, syn: seq}
		switch proto {
		case 6:
			s.state = natOpening
			t.tcp.Add(1)
		case 17:
			s.state = natDatagram
		default:
			s.state = natEcho
		}
		t.sessions[flow] = s
		t.ports[natPort{n, proto, allocated}] = s
	}
	if reply != nil {
		s.reply = reply
	}
	s.seen = now
	if proto == 6 {
		t.observeLocked(s, flags, true, now)
	}
	if fragment {
		t.fragmentLocked(t.fragOut, natFragment{proto, flow.src.Addr(), flow.dst.Addr(), id}, s, now)
	}
	port := s.port
	t.mu.Unlock()
	rewriteSessionAddress(pkt, proto, off, true, local, port)
	return true, nil
}

func (t *packetNAT) fragmentLocked(table map[natFragment]natFragmentEntry, key natFragment, s *natSession, now time.Time) {
	if len(table) >= natMaxFragments {
		for k, e := range table {
			if now.Sub(e.seen) >= natFragmentIdle {
				delete(table, k)
			}
		}
		if len(table) >= natMaxFragments {
			return
		}
	}
	table[key] = natFragmentEntry{s, now}
}

// inbound translates a packet for the overlay address back to its session.
// It returns the session's reply function, nil for the client's handler.
// ok reports whether the packet belonged to a session; a retired session's
// packet is consumed and out is nil.
func (t *packetNAT) inbound(n *netstack, p []byte, now time.Time) (out []byte, reply func([]byte), ok bool) {
	proto, off, ok := ipUpperInfo(p)
	if !ok {
		return nil, nil, false
	}
	fragment, first, id := fragmentOf(p)
	if fragment && !first {
		src, dst, _ := ipAddresses(p)
		t.mu.Lock()
		entry, found := t.fragIn[natFragment{proto, src, dst, id}]
		var addr netip.Addr
		if found {
			entry.session.seen = now
			addr, reply = entry.session.flow.src.Addr(), entry.session.reply
		}
		retired := found && entry.session.state == natRetired
		t.mu.Unlock()
		if !found {
			return nil, nil, false
		}
		if retired {
			return nil, nil, true
		}
		out = append([]byte(nil), p...)
		setDestination(out, addr)
		return out, reply, true
	}
	if proto == 1 && len(p) >= off+8 && isICMPv4Error(p[off]) || proto == 58 && len(p) >= off+8 && isICMPv6Error(p[off]) {
		return t.inboundError(n, p, proto, off, now)
	}
	flow, ok := sessionFlow(p, off, proto, false)
	if !ok {
		return nil, nil, false
	}
	var flags byte
	if proto == 6 {
		flags = p[off+13]
	}
	t.mu.Lock()
	s := t.ports[natPort{n, proto, flow.dst.Port()}]
	// Only the session's far end may answer on its port.
	if s == nil || s.flow.dst.Addr() != flow.src.Addr() || s.flow.dst.Port() != flow.src.Port() {
		t.mu.Unlock()
		return nil, nil, false
	}
	if s.state == natRetired {
		t.mu.Unlock()
		return nil, nil, true
	}
	s.seen = now
	if proto == 6 {
		t.observeLocked(s, flags, false, now)
	}
	if fragment {
		t.fragmentLocked(t.fragIn, natFragment{proto, flow.src.Addr(), flow.dst.Addr(), id}, s, now)
	}
	source, reply := s.flow.src, s.reply
	t.mu.Unlock()
	out = append([]byte(nil), p...)
	rewriteSessionAddress(out, proto, off, false, source.Addr(), source.Port())
	return out, reply, true
}

// inboundError translates an ICMP error quoting a session's packet: the
// quoted source and port and the outer destination return to the session's.
func (t *packetNAT) inboundError(n *netstack, p []byte, proto uint8, off int, now time.Time) ([]byte, func([]byte), bool) {
	inner := p[off+8:]
	if len(inner) < 1 {
		return nil, nil, false
	}
	innerProto, innerOff, ok := ipUpperInfo(inner)
	if !ok || len(inner) < innerOff+8 {
		return nil, nil, false
	}
	if fragment, first, _ := fragmentOf(inner); fragment && !first {
		return nil, nil, false
	}
	quoted, ok := sessionFlow(inner, innerOff, innerProto, true)
	if !ok {
		return nil, nil, false
	}
	t.mu.Lock()
	s := t.ports[natPort{n, innerProto, quoted.src.Port()}]
	if s == nil || s.flow.dst != quoted.dst {
		t.mu.Unlock()
		return nil, nil, false
	}
	if s.state == natRetired {
		t.mu.Unlock()
		return nil, nil, true
	}
	s.seen = now
	source, reply := s.flow.src, s.reply
	t.mu.Unlock()
	out := append([]byte(nil), p...)
	inner = out[off+8:]
	rewriteQuotedSource(inner, innerProto, innerOff, source.Addr(), source.Port())
	// The outer destination, then the ICMP checksum over the changed quote.
	setDestination(out, source.Addr())
	out[off+2], out[off+3] = 0, 0
	if proto == 1 {
		binary.BigEndian.PutUint16(out[off+2:], ippkt.Checksum(out[off:]))
	} else {
		binary.BigEndian.PutUint16(out[off+2:], ippkt.ICMPv6Checksum(out[8:24], out[24:40], out[off:]))
	}
	return out, reply, true
}

// owns reports whether a TCP packet from the netstack to the overlay
// address belongs to a live session of n.
func (t *packetNAT) owns(n *netstack, raw []byte) bool {
	proto, off, ok := ipUpperInfo(raw)
	if !ok || proto != 6 {
		return false
	}
	flow, ok := sessionFlow(raw, off, proto, false)
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	s := t.ports[natPort{n, 6, flow.dst.Port()}]
	return s != nil && s.flow.dst == flow.src
}

func (t *packetNAT) observeLocked(s *natSession, flags byte, outbound bool, now time.Time) {
	if s.state == natRetired {
		return
	}
	switch {
	case flags&ippkt.TCPRst != 0:
		t.retireLocked(s, now)
	case flags&ippkt.TCPFin != 0:
		s.state = natClosing
	case s.state == natOpening && flags&ippkt.TCPAck != 0 && flags&ippkt.TCPSyn == 0:
		s.state = natOpen
	}
}

// retireLocked ends a session: it leaves the flow table, so the next SYN of
// the flow opens a new session; its port stays held for late packets.
func (t *packetNAT) retireLocked(s *natSession, now time.Time) {
	if s.state == natRetired {
		return
	}
	if s.flow.proto == 6 {
		t.tcp.Add(-1)
	}
	if t.sessions[s.flow] == s {
		delete(t.sessions, s.flow)
	}
	s.state = natRetired
	s.seen = now
}

// forget retires the session of a flow.
func (t *packetNAT) forget(flow natFlow) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if s := t.sessions[flow]; s != nil {
		t.retireLocked(s, time.Now())
	}
}

// sweep retires idle sessions and frees the ports of retired ones.
func (t *packetNAT) sweep(now time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, s := range t.ports {
		if now.Sub(s.seen) < s.state.idle() {
			continue
		}
		if s.state != natRetired {
			t.retireLocked(s, now)
			continue
		}
		delete(t.ports, key)
		s.release()
	}
	for _, table := range []map[natFragment]natFragmentEntry{t.fragOut, t.fragIn} {
		for key, e := range table {
			if now.Sub(e.seen) >= natFragmentIdle || e.session.state == natRetired && now.Sub(e.session.seen) >= natRetiredHold {
				delete(table, key)
			}
		}
	}
}

// close drops every session of a netstack that is closing.
func (t *packetNAT) close(n *netstack) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for key, s := range t.ports {
		if s.n != n {
			continue
		}
		if s.state != natRetired && s.flow.proto == 6 {
			t.tcp.Add(-1)
		}
		if t.sessions[s.flow] == s {
			delete(t.sessions, s.flow)
		}
		delete(t.ports, key)
		s.release()
	}
	for _, table := range []map[natFragment]natFragmentEntry{t.fragOut, t.fragIn} {
		for key, e := range table {
			if e.session.n == n {
				delete(table, key)
			}
		}
	}
}

func setSource(p []byte, addr netip.Addr) {
	if p[0]>>4 == 4 {
		old := append([]byte(nil), p[12:16]...)
		copy(p[12:16], addr.AsSlice())
		binary.BigEndian.PutUint16(p[10:], ippkt.AdjustChecksum(binary.BigEndian.Uint16(p[10:]), old, p[12:16]))
		return
	}
	copy(p[8:24], addr.AsSlice())
}

// rewriteSessionAddress sets the source (outbound) or destination (inbound)
// address and port of a session packet, adjusting the checksums.
func rewriteSessionAddress(p []byte, proto uint8, off int, outbound bool, addr netip.Addr, port uint16) {
	addrOff, portOff := 12, off
	if p[0]>>4 == 6 {
		addrOff = 8
	}
	if !outbound {
		addrOff += addr.BitLen() / 8
		portOff = off + 2
	}
	if proto == 1 || proto == 58 {
		portOff = off + 4
	}
	oldAddr := append([]byte(nil), p[addrOff:addrOff+addr.BitLen()/8]...)
	newAddr := addr.AsSlice()
	var oldPort, newPort [2]byte
	copy(oldPort[:], p[portOff:portOff+2])
	binary.BigEndian.PutUint16(newPort[:], port)
	copy(p[addrOff:], newAddr)
	copy(p[portOff:], newPort[:])
	if p[0]>>4 == 4 {
		binary.BigEndian.PutUint16(p[10:], ippkt.AdjustChecksum(binary.BigEndian.Uint16(p[10:]), oldAddr, newAddr))
	}
	csum := -1
	pseudo := true
	switch proto {
	case 6:
		csum = off + 16
	case 17:
		csum = off + 6
		if p[0]>>4 == 4 && binary.BigEndian.Uint16(p[csum:]) == 0 {
			return // IPv4 UDP without a checksum
		}
	case 1:
		csum, pseudo = off+2, false
	case 58:
		csum = off + 2
	}
	c := binary.BigEndian.Uint16(p[csum:])
	if pseudo {
		c = ippkt.AdjustChecksum(c, oldAddr, newAddr)
	}
	c = ippkt.AdjustChecksum(c, oldPort[:], newPort[:])
	if proto == 17 && c == 0 {
		c = 0xffff
	}
	binary.BigEndian.PutUint16(p[csum:], c)
}

// rewriteQuotedSource restores the source of a quoted session packet. The
// quote may be truncated, so only the IPv4 header checksum is recomputed;
// the quoted transport checksum is adjusted when present.
func rewriteQuotedSource(inner []byte, proto uint8, off int, addr netip.Addr, port uint16) {
	addrOff := 12
	if inner[0]>>4 == 6 {
		addrOff = 8
	}
	size := addr.BitLen() / 8
	oldAddr := append([]byte(nil), inner[addrOff:addrOff+size]...)
	copy(inner[addrOff:], addr.AsSlice())
	if inner[0]>>4 == 4 {
		ihl := int(inner[0]&0x0f) * 4
		inner[10], inner[11] = 0, 0
		binary.BigEndian.PutUint16(inner[10:], ippkt.Checksum(inner[:ihl]))
	}
	portOff := off
	if proto == 1 || proto == 58 {
		portOff = off + 4
	}
	var oldPort, newPort [2]byte
	copy(oldPort[:], inner[portOff:portOff+2])
	binary.BigEndian.PutUint16(newPort[:], port)
	copy(inner[portOff:], newPort[:])
	csum := -1
	switch proto {
	case 6:
		csum = off + 16
	case 17:
		csum = off + 6
	case 1, 58:
		csum = off + 2
	}
	if len(inner) < csum+2 {
		return
	}
	c := binary.BigEndian.Uint16(inner[csum:])
	if proto == 17 && c == 0 && inner[0]>>4 == 4 {
		return
	}
	if proto != 1 {
		c = ippkt.AdjustChecksum(c, oldAddr, addr.AsSlice())
	}
	c = ippkt.AdjustChecksum(c, oldPort[:], newPort[:])
	binary.BigEndian.PutUint16(inner[csum:], c)
}

func setDestination(p []byte, addr netip.Addr) {
	if p[0]>>4 == 4 {
		old := append([]byte(nil), p[16:20]...)
		copy(p[16:20], addr.AsSlice())
		binary.BigEndian.PutUint16(p[10:], ippkt.AdjustChecksum(binary.BigEndian.Uint16(p[10:]), old, p[16:20]))
		return
	}
	copy(p[24:40], addr.AsSlice())
}

// flatten copies a stack packet into one slice.
func flatten(packet *stack.PacketBuffer) []byte {
	out := make([]byte, 0, packet.Size())
	views, offset := packet.AsViewList()
	for view := views.Front(); view != nil; view = view.Next() {
		chunk := view.AsSlice()
		if offset >= len(chunk) {
			offset -= len(chunk)
			continue
		}
		out = append(out, chunk[offset:]...)
		offset = 0
	}
	return out
}

package forwarding

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"

	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

var (
	ErrNetwork     = errors.New("unknown virtual network")
	ErrSource      = errors.New("packet source is not admitted")
	ErrDestination = errors.New("packet destination is not admitted")
	ErrPeer        = errors.New("packet arrived from an unconfigured neighbor")
	ErrUnreachable = errors.New("no route to destination")
	ErrMTU         = errors.New("packet exceeds network MTU")
	ErrLoop        = errors.New("route would return the packet to its ingress neighbor")
)

// dropReasons name the counts of packets from peers that were neither
// delivered nor forwarded; an oversize packet counts as MTU dropped instead.
var dropReasons = [...]struct {
	err  error
	name string
}{
	{ErrNetwork, "network"},
	{ErrPeer, "peer"},
	{ErrSource, "source"},
	{ErrDestination, "destination"},
	{ErrUnreachable, "unreachable"},
	{wire.ErrHopLimit, "hop_limit"},
	{ErrLoop, "loop"},
}

// TCPIntercept may take a transit TCP packet before it is forwarded. It must
// copy raw if it keeps it, and return true only when it consumed the packet.
type TCPIntercept func(network model.ID, raw []byte) bool

type Send func(context.Context, model.ID, model.ID, []byte) error
type Deliver func(context.Context, model.ID, []byte) error

type BatchOptions struct {
	Deliver func(context.Context, model.ID, [][]byte) error
	// SendOwned takes ownership of every buffer even on error; it must not
	// retain the caller's slice.
	SendOwned func(context.Context, model.ID, model.ID, []*packetbuf.Buffer) error
}

type node struct {
	id      model.ID
	address netip.Addr
	wire    [16]byte
	index   uint16
	// client marks a leaf node: it only originates its own traffic.
	client bool
}

type network struct {
	id            model.ID
	header        [wire.OverlayHeaderSize]byte
	self          model.Node
	mtu           int
	byAddress     map[netip.Addr]*node
	overlay       netip.Prefix
	subnets       map[netip.Prefix][]exit
	prefixLengths []int
	byNode        map[[16]byte]*node
	byIndex       map[uint16]*node
	peers         map[model.ID]bool
	// routes lists each destination's next hops, lowest Node ID first.
	routes map[model.ID][]model.ID
	costs  map[model.ID]uint64
	ecmp   bool
}

// exit is one Node advertising a prefix.
type exit struct {
	node   *node
	metric uint32
}
type table struct {
	agentID  model.ID
	revision uint64
	networks map[model.ID]*network
	byWire   map[[16]byte]*network
}

// Router swaps immutable forwarding tables atomically. Send chooses the active
// Link of the requested Edge; that choice must never alter the graph edge weight.
// Callbacks must not retain packet buffers unless they copy them.
// SessionReplayHandler consumes an authenticated KindSessionReplay frame addressed to this Node.
type SessionReplayHandler func(network, source model.ID, payload []byte)

type Router struct {
	state          atomic.Pointer[table]
	send           Send
	deliver        Deliver
	deliverBatch   func(context.Context, model.ID, [][]byte) error
	sendOwnedBatch func(context.Context, model.ID, model.ID, []*packetbuf.Buffer) error
	tcpIntercept   atomic.Pointer[TCPIntercept]
	mtuDropped     atomic.Pointer[atomic.Uint64]
	sessionReplay  atomic.Pointer[SessionReplayHandler]
	drops          atomic.Pointer[DropCounts]
	drainingPeers  atomic.Pointer[DrainingPeers]
}

// DrainingPeers tracks (network, peer) pairs whose direct edge is draining
// after being disabled while the peer remains an admitted node in the network.
// It admits in-flight ingress frames without permitting outbound routing.
type DrainingPeers struct {
	mu     sync.RWMutex
	counts map[[2]model.ID]int
	active atomic.Bool
}

func (d *DrainingPeers) Add(network, peer model.ID) {
	if d == nil {
		return
	}
	d.mu.Lock()
	if d.counts == nil {
		d.counts = map[[2]model.ID]int{}
	}
	d.counts[[2]model.ID{network, peer}]++
	d.active.Store(true)
	d.mu.Unlock()
}

func (d *DrainingPeers) Remove(network, peer model.ID) {
	if d == nil {
		return
	}
	d.mu.Lock()
	k := [2]model.ID{network, peer}
	if n := d.counts[k]; n <= 1 {
		delete(d.counts, k)
	} else {
		d.counts[k] = n - 1
	}
	d.active.Store(len(d.counts) > 0)
	d.mu.Unlock()
}

func (d *DrainingPeers) Contains(network, peer model.ID) bool {
	if d == nil || !d.active.Load() {
		return false
	}
	d.mu.RLock()
	ok := d.counts[[2]model.ID{network, peer}] > 0
	d.mu.RUnlock()
	return ok
}

// SetDrainingPeers attaches the shared draining-peer set that outlives Router
// replacements across configuration updates.
func (r *Router) SetDrainingPeers(peers *DrainingPeers) { r.drainingPeers.Store(peers) }

// DropCounts counts the packets from peers that were neither delivered nor
// forwarded, by dropReasons, and those malformed or otherwise refused. Whoever
// replaces Routers as its configuration changes gives each the same one.
type DropCounts struct {
	byReason [len(dropReasons)]atomic.Uint64
	other    atomic.Uint64
}

// Dropped reports the packets from peers that were neither delivered nor
// forwarded, by reason, as peer_packets_dropped_<reason>.
func (r *Router) Dropped() map[string]uint64 {
	drops := r.drops.Load()
	counts := map[string]uint64{"peer_packets_dropped_other": drops.other.Load()}
	for i, reason := range dropReasons {
		counts["peer_packets_dropped_"+reason.name] = drops.byReason[i].Load()
	}
	return counts
}

func (r *Router) countDrop(err error) {
	if errors.Is(err, ErrMTU) {
		return
	}
	drops := r.drops.Load()
	for i, reason := range dropReasons {
		if errors.Is(err, reason.err) {
			drops.byReason[i].Add(1)
			return
		}
	}
	drops.other.Add(1)
}

// SetSessionReplay installs or removes (nil) the handler for KindSessionReplay control frames.
func (r *Router) SetSessionReplay(handler SessionReplayHandler) {
	if handler == nil {
		r.sessionReplay.Store(nil)
		return
	}
	r.sessionReplay.Store(&handler)
}

// SendSessionReplay routes an out-of-band session replay request toward destinationID.
func (r *Router) SendSessionReplay(ctx context.Context, networkID, destinationID model.ID, payload []byte) error {
	if len(payload) != 20 {
		return errors.New("invalid session replay payload length")
	}
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	dest := n.byNode[destinationID.Wire()]
	if dest == nil || dest.id == n.self.ID {
		return ErrDestination
	}
	nextHop, ok := n.next(dest.id, func() uint64 { return binary.BigEndian.Uint64(payload[:8]) })
	if !ok {
		return ErrUnreachable
	}
	frame, err := wire.AppendOverlay(nil, wire.OverlayHeader{
		Kind:        wire.OverlaySessionReplay,
		Network:     networkID.Wire(),
		Source:      n.self.ID.Wire(),
		Destination: dest.wire,
		HopLimit:    wire.DefaultHopLimit,
	}, payload)
	if err != nil {
		return err
	}
	return r.send(ctx, n.id, nextHop, frame)
}

// SetMTUDropped installs the counter of packets dropped for exceeding their
// network's MTU, which outlives the Router.
func (r *Router) SetMTUDropped(counter *atomic.Uint64) { r.mtuDropped.Store(counter) }

// SetDropCounts makes the Router count its drops in counts.
func (r *Router) SetDropCounts(counts *DropCounts) { r.drops.Store(counts) }

// oversize counts a packet over its network's MTU and returns ErrMTU.
func (r *Router) oversize() error {
	if c := r.mtuDropped.Load(); c != nil {
		c.Add(1)
	}
	return ErrMTU
}

// SetTCPIntercept installs or removes (nil) the transit TCP hook.
func (r *Router) SetTCPIntercept(intercept TCPIntercept) {
	if intercept == nil {
		r.tcpIntercept.Store(nil)
		return
	}
	r.tcpIntercept.Store(&intercept)
}

func New(snapshot model.Snapshot, send Send, deliver Deliver, batches ...BatchOptions) (*Router, error) {
	if send == nil || deliver == nil {
		return nil, errors.New("forwarding callbacks are required")
	}
	router := &Router{send: send, deliver: deliver}
	router.drops.Store(&DropCounts{})
	if len(batches) > 0 {
		router.deliverBatch = batches[0].Deliver
		router.sendOwnedBatch = batches[0].SendOwned
	}
	if err := router.Configure(snapshot); err != nil {
		return nil, err
	}
	return router, nil
}
func (r *Router) Configure(snapshot model.Snapshot) error {
	if err := snapshot.Validate(snapshot.AgentID); err != nil {
		return err
	}
	previous := r.state.Load()
	if previous != nil && (previous.agentID != snapshot.AgentID || snapshot.Revision < previous.revision) {
		return errors.New("forwarding table identity change or revision rollback")
	}
	next := &table{agentID: snapshot.AgentID, revision: snapshot.Revision, networks: map[model.ID]*network{}, byWire: map[[16]byte]*network{}}
	for _, config := range snapshot.Networks {
		n := &network{id: config.ID, self: config.Self, mtu: config.MTU, byAddress: map[netip.Addr]*node{}, byNode: map[[16]byte]*node{}, byIndex: map[uint16]*node{}, peers: map[model.ID]bool{}, routes: map[model.ID][]model.ID{}, costs: map[model.ID]uint64{}, ecmp: config.EqualCostPaths == model.EqualCostECMP}
		// Snapshot validation above is the sole place where IDs need checking.
		header, err := wire.AppendOverlay(nil, wire.OverlayHeader{Network: config.ID.Wire(), Source: config.Self.ID.Wire(), Destination: config.Self.ID.Wire(), HopLimit: wire.DefaultHopLimit}, []byte{0})
		if err != nil {
			return err
		}
		copy(n.header[:], header)
		next.byWire[wire.OverlayNetwork(header)] = n
		n.overlay = config.CIDR
		n.subnets = map[netip.Prefix][]exit{}
		lengths := map[int]bool{}
		for _, dest := range config.Directory {
			entry := &node{id: dest.NodeID, address: dest.Address, index: dest.Index, client: dest.Client}
			entry.wire = dest.NodeID.Wire()
			n.byAddress[dest.Address] = entry
			n.byNode[entry.wire] = entry
			n.byIndex[entry.index] = entry
			for _, subnet := range dest.AdvertisedSubnets {
				n.subnets[subnet.Prefix] = append(n.subnets[subnet.Prefix], exit{entry, subnet.Metric})
				lengths[subnet.Prefix.Bits()] = true
			}
		}
		for _, exits := range n.subnets {
			slices.SortFunc(exits, func(a, b exit) int { return cmp.Compare(a.node.id, b.node.id) })
		}
		for bits := range lengths {
			n.prefixLengths = append(n.prefixLengths, bits)
		}
		slices.Sort(n.prefixLengths)
		slices.Reverse(n.prefixLengths)
		for _, peer := range config.Peers {
			n.peers[peer.Node.ID] = true
		}
		for _, route := range config.Routes {
			n.routes[route.Destination] = append([]model.ID{route.NextHop}, route.Alternates...)
			n.costs[route.Destination] = route.Cost
		}
		next.networks[config.ID] = n
	}
	// Configuration application has one owner. CAS detects accidental competing
	// reconcilers instead of silently publishing an older table after a newer one.
	if !r.state.CompareAndSwap(previous, next) {
		return errors.New("concurrent forwarding table update")
	}
	return nil
}

func (r *Router) FromTunnel(ctx context.Context, networkID model.ID, raw []byte) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	buffer, nextHop, err := r.encapsulate(ctx, n, raw)
	if err != nil || buffer == nil {
		return err
	}
	defer buffer.Release()
	return r.send(ctx, networkID, nextHop, buffer.Data)
}

// FromTunnelBatch preserves immediately available TUN bursts across routing and
// enqueue. Only consecutive frames for the same next hop are grouped. Invalid
// packets are dropped independently, and callbacks borrow storage until return.
func (r *Router) FromTunnelBatch(ctx context.Context, networkID model.ID, packets [][]byte) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	var owners [packetbuf.BatchSize]*packetbuf.Buffer
	var frames [packetbuf.BatchSize][]byte
	var nextHop model.ID
	count := 0
	var result error
	flush := func() {
		if count == 0 {
			return
		}
		if r.sendOwnedBatch != nil {
			result = errors.Join(result, r.sendOwnedBatch(ctx, networkID, nextHop, owners[:count]))
		} else {
			for _, frame := range frames[:count] {
				result = errors.Join(result, r.send(ctx, networkID, nextHop, frame))
			}
		}
		if r.sendOwnedBatch == nil {
			packetbuf.ReleaseAll(owners[:count])
		}
		clear(owners[:count])
		clear(frames[:count])
		count = 0
	}
	for _, raw := range packets {
		buffer, hop, err := r.encapsulate(ctx, n, raw)
		if err != nil {
			result = errors.Join(result, err)
			continue
		}
		if buffer == nil {
			continue
		}
		if count == len(frames) || hop != nextHop {
			flush()
		}
		nextHop = hop
		owners[count], frames[count] = buffer, buffer.Data
		count++
	}
	flush()
	return result
}

func (r *Router) encapsulate(ctx context.Context, n *network, raw []byte) (*packetbuf.Buffer, model.ID, error) {
	if len(raw) > n.mtu {
		return nil, "", r.oversize()
	}
	info, err := ippkt.InspectIP(raw)
	if err != nil {
		return nil, "", err
	}
	if info.Source != n.self.Address && !n.admits(n.byAddress[n.self.Address], info.Source) {
		return nil, "", ErrSource
	}
	flow := func() uint64 { return info.Flow }
	destination, err := n.exit(info.Destination, flow)
	if err != nil {
		return nil, "", err
	}
	if destination.id == n.self.ID {
		return nil, "", r.deliver(ctx, n.id, raw)
	}
	nextHop, ok := n.next(destination.id, flow)
	if !ok {
		return nil, "", ErrUnreachable
	}
	// Room for the two-byte prefix of a Link's IP message.
	buffer := packetbuf.GetHeadroom(wire.OverlayHeaderSize+len(raw), 2)
	frame := buffer.Data[:wire.OverlayHeaderSize+len(raw)]
	copy(frame, n.header[:])
	wire.SetOverlayDestination(frame, destination.wire)
	copy(frame[wire.OverlayHeaderSize:], raw)
	buffer.Data = frame
	return buffer, nextHop, nil
}

// FromPeerOwnedBatch must receive the Node ID authenticated by the peer
// Channel, never an unauthenticated ID read from the packet itself. Transit
// Nodes are trusted hop forwarders; the IP/Node directory check is admission,
// not end-to-end signing.
//
// FromPeerOwnedBatch takes ownership of every buffer. A transit frame is
// forwarded in its own buffer, its hop limits decremented in place; local
// packets are delivered in batches.
func (r *Router) FromPeerOwnedBatch(ctx context.Context, peerID model.ID, owners []*packetbuf.Buffer) error {
	var result error
	var deliverNetwork model.ID
	var packets [packetbuf.BatchSize][]byte
	delivered := 0
	flushDeliver := func() {
		if delivered == 0 {
			return
		}
		if r.deliverBatch != nil {
			result = errors.Join(result, r.deliverBatch(ctx, deliverNetwork, packets[:delivered]))
		} else {
			for _, raw := range packets[:delivered] {
				result = errors.Join(result, r.deliver(ctx, deliverNetwork, raw))
			}
		}
		clear(packets[:delivered])
		delivered = 0
	}
	deliver := func(_ context.Context, id model.ID, raw []byte) error {
		if id != deliverNetwork || delivered == len(packets) {
			flushDeliver()
		}
		deliverNetwork = id
		packets[delivered] = raw
		delivered++
		return nil
	}
	var sendNetwork, sendHop model.ID
	var sends [packetbuf.BatchSize]*packetbuf.Buffer
	sending := 0
	flushSend := func() {
		if sending == 0 {
			return
		}
		if r.sendOwnedBatch != nil {
			result = errors.Join(result, r.sendOwnedBatch(ctx, sendNetwork, sendHop, sends[:sending]))
		} else {
			for _, b := range sends[:sending] {
				result = errors.Join(result, r.send(ctx, sendNetwork, sendHop, b.Data))
				b.Release()
			}
		}
		clear(sends[:sending])
		sending = 0
	}
	current := 0
	forward := func(network, next model.ID) {
		if network != sendNetwork || next != sendHop || sending == len(sends) {
			flushSend()
		}
		sendNetwork, sendHop = network, next
		sends[sending], owners[current] = owners[current], nil
		sending++
	}
	for i, owner := range owners {
		current = i
		if err := r.fromPeer(ctx, peerID, owner.Data, deliver, forward); err != nil {
			r.countDrop(err)
			result = errors.Join(result, err)
		}
	}
	flushSend()
	flushDeliver()
	for i, owner := range owners {
		owner.Release()
		owners[i] = nil
	}
	return result
}

// fromPeer forwards a transit frame with forward, which takes the caller's
// buffer; its hop limits are decremented in place.
func (r *Router) fromPeer(ctx context.Context, peerID model.ID, frame []byte, deliver Deliver, forward func(network, next model.ID)) error {
	p, raw, err := wire.ParseOverlay(frame)
	if err != nil {
		return err
	}
	current := r.state.Load()
	n := current.byWire[p.Network]
	if n == nil {
		return ErrNetwork
	}
	if !n.peers[peerID] {
		if dp := r.drainingPeers.Load(); dp == nil || !dp.Contains(n.id, peerID) {
			return ErrPeer
		}
	}
	if len(raw) > n.mtu {
		return r.oversize()
	}
	source, ok := n.byNode[p.Source]
	if !ok || source.id == n.self.ID || !n.mayRelay(peerID, source) {
		return ErrSource
	}
	destination, ok := n.byNode[p.Destination]
	if !ok {
		return ErrDestination
	}
	if p.Kind == wire.OverlaySessionReplay {
		if len(raw) != 20 {
			return errors.New("invalid session replay payload")
		}
		if destination.id == n.self.ID {
			if h := r.sessionReplay.Load(); h != nil {
				(*h)(n.id, source.id, raw)
			}
			return nil
		}
		if p.HopLimit <= 1 {
			return wire.ErrHopLimit
		}
		nextHop, ok := n.next(destination.id, func() uint64 { return binary.BigEndian.Uint64(raw[:8]) })
		if !ok {
			return ErrUnreachable
		}
		if nextHop == peerID {
			return ErrLoop
		}
		wire.DecrementOverlayHop(frame)
		forward(n.id, nextHop)
		return nil
	}
	info, err := ippkt.InspectAddresses(raw)
	if err != nil {
		return err
	}
	if info.Source != source.address && !n.admits(source, info.Source) {
		return ErrSource
	}
	if info.Destination != destination.address && !n.admits(destination, info.Destination) {
		return ErrDestination
	}
	if destination.id == n.self.ID {
		return deliver(ctx, n.id, raw)
	}
	if p.HopLimit <= 1 {
		return wire.ErrHopLimit
	}
	nextHop, ok := n.next(destination.id, func() uint64 { flow, _ := ippkt.InspectIP(raw); return flow.Flow })
	if !ok {
		return ErrUnreachable
	}
	if nextHop == peerID {
		return ErrLoop
	}
	// The hop limit ends here before a stream could carry the packet on.
	if ippkt.IPHopLimit(raw) <= 1 {
		return r.timeExceeded(ctx, n, raw)
	}
	if intercept := r.tcpIntercept.Load(); intercept != nil && ippkt.IsTCP(raw) && (*intercept)(n.id, raw) {
		return nil
	}
	wire.DecrementOverlayHop(frame)
	ippkt.DecrementIPHopLimit(frame[wire.OverlayHeaderSize:])
	forward(n.id, nextHop)
	return nil
}

func (r *Router) timeExceeded(ctx context.Context, n *network, raw []byte) error {
	reply := ippkt.TimeExceeded(raw, n.self.Address)
	if reply == nil {
		return nil
	}
	buffer, hop, err := r.encapsulate(ctx, n, reply)
	if err != nil || buffer == nil {
		return err
	}
	defer buffer.Release()
	return r.send(ctx, n.id, hop, buffer.Data)
}

// RebuildHeader rebuilds the header an IP message does not carry. Source and
// destination are the owners of the inner addresses: the only Nodes fromPeer
// admits for them, so the rebuilt frame passes every fromPeer check.
func (r *Router) RebuildHeader(header []byte, networkWire [16]byte, hopLimit uint8, payload []byte) bool {
	n := r.state.Load().byWire[networkWire]
	if n == nil {
		return false
	}
	info, err := ippkt.InspectAddresses(payload)
	if err != nil {
		return false
	}
	source := n.sourceOwner(info.Source)
	destination, err := n.exit(info.Destination, func() uint64 { flow, _ := ippkt.InspectIP(payload); return flow.Flow })
	if source == nil || err != nil {
		return false
	}
	wire.PutOverlayHeader(header, wire.OverlayHeader{Kind: wire.OverlayIP, HopLimit: hopLimit, Network: networkWire, Source: source.wire, Destination: destination.wire})
	return true
}

// advertisers returns the Nodes advertising the longest prefix that matches
// ip, without allocations. Overlay addresses never match a prefix, including
// /0, and loopback, multicast and link-local addresses never leave.
func (n *network) advertisers(ip netip.Addr) []exit {
	if n.overlay.Contains(ip) || !ip.IsGlobalUnicast() {
		return nil
	}
	for _, bits := range n.prefixLengths {
		if bits > ip.BitLen() {
			continue
		}
		if exits := n.subnets[netip.PrefixFrom(ip, bits).Masked()]; exits != nil {
			return exits
		}
	}
	return nil
}

func (n *network) hasDestination(ip netip.Addr) bool {
	return n.byAddress[ip] != nil || len(n.advertisers(ip)) > 0
}

// exit chooses the Node that receives traffic to ip: the overlay host, or the
// advertiser of the longest matching prefix with the lowest path cost plus
// metric. A tie goes to the lowest Node ID, or with ECMP to the flow's hash;
// flow is called only then. Unreachable advertisers are skipped; when none is
// reachable ErrUnreachable is returned rather than using a shorter prefix or an
// arbitrary unreachable exit.
func (n *network) exit(ip netip.Addr, flow func() uint64) (*node, error) {
	if host := n.byAddress[ip]; host != nil {
		return host, nil
	}
	exits := n.advertisers(ip)
	if len(exits) == 0 {
		return nil, ErrDestination
	}
	best, reachable := ^uint64(0), false
	for _, e := range exits {
		if cost, ok := n.exitCost(e); ok && cost < best {
			best, reachable = cost, true
		}
	}
	if !reachable {
		return nil, ErrUnreachable
	}
	ties := uint64(0)
	for _, e := range exits {
		if cost, ok := n.exitCost(e); ok && cost == best {
			ties++
		}
	}
	pick := uint64(0)
	if ties > 1 && n.ecmp {
		pick = flow() % ties
	}
	// Exits are in Node ID order, so pick 0 is the lowest ID.
	for _, e := range exits {
		if cost, ok := n.exitCost(e); ok && cost == best {
			if pick == 0 {
				return e.node, nil
			}
			pick--
		}
	}
	return nil, ErrUnreachable
}

func (n *network) exitCost(e exit) (uint64, bool) {
	if e.node.id == n.self.ID {
		return uint64(e.metric), true
	}
	cost, ok := n.costs[e.node.id]
	return cost + uint64(e.metric), ok
}

// admits reports whether candidate may send or receive traffic for ip: it is
// the overlay host, or it advertises a prefix containing ip. The ingress
// chooses the exit; transit Nodes forward toward the frame's Destination and
// only check that it admits the packet's address.
func (n *network) admits(candidate *node, ip netip.Addr) bool {
	if candidate == nil {
		return false
	}
	if host := n.byAddress[ip]; host != nil {
		return host == candidate
	}
	if n.overlay.Contains(ip) || !ip.IsGlobalUnicast() {
		return false
	}
	for _, bits := range n.prefixLengths {
		if bits > ip.BitLen() {
			continue
		}
		for _, e := range n.subnets[netip.PrefixFrom(ip, bits).Masked()] {
			if e.node == candidate {
				return true
			}
		}
	}
	return false
}

// sourceOwner names a source Node for a header an IP message omits: the
// overlay host, or an advertiser of the longest matching prefix other than
// this Node, which never receives its own traffic from a peer.
// mayRelay reports whether a frame from source may arrive from neighbor peerID.
// A client neighbor never carries other nodes' traffic, so everything it sends
// must be its own.
func (n *network) mayRelay(peerID model.ID, source *node) bool {
	if source == nil {
		return false
	}
	if source.id == peerID {
		return true
	}
	peer := n.byNode[peerID.Wire()]
	return peer == nil || !peer.client
}

func (n *network) sourceOwner(ip netip.Addr) *node {
	if host := n.byAddress[ip]; host != nil {
		return host
	}
	var self *node
	for _, e := range n.advertisers(ip) {
		if e.node.id != n.self.ID {
			return e.node
		}
		self = e.node
	}
	return self
}

// next returns the next hop toward destination: the lowest Node ID, or with
// ECMP one of the equal-cost hops by the flow's hash.
func (n *network) next(destination model.ID, flow func() uint64) (model.ID, bool) {
	hops := n.routes[destination]
	switch {
	case len(hops) == 0:
		return "", false
	case len(hops) == 1 || !n.ecmp:
		return hops[0], true
	}
	return hops[flow()%uint64(len(hops))], true
}

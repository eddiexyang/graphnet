package forwarding

import (
	"context"
	"errors"
	"net/netip"

	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// TCPIngress validates local access packets before the userspace TCP stack sees
// them.
func (r *Router) TCPIngress(networkID model.ID, raw []byte) error {
	return r.tcpIngress(networkID, raw, len(raw))
}

// TCPIngressGSO admits only native access TCP with validated kernel segmentation
// metadata. The MTU still bounds each resulting IP segment; ordinary access
// packets retain their full-packet MTU bound.
func (r *Router) TCPIngressGSO(networkID model.ID, raw []byte, segmentSize int) error {
	if segmentSize <= 0 || segmentSize > len(raw) || len(raw) > 65535 || !ippkt.IsTCP(raw) {
		return ErrMTU
	}
	return r.tcpIngress(networkID, raw, segmentSize)
}

func (r *Router) tcpIngress(networkID model.ID, raw []byte, segmentSize int) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	if segmentSize > n.mtu {
		return ErrMTU
	}
	info, err := ippkt.InspectAddresses(raw)
	if err != nil {
		return err
	}
	if err := r.agentTraffic(n, raw, info.Destination); err != nil {
		return err
	}
	if !n.admits(n.byAddress[n.self.Address], info.Source) {
		return ErrSource
	}
	if !n.hasDestination(info.Destination) {
		return ErrDestination
	}
	if r.loopGuard.Load() != nil {
		// The access stack would take the connection, and its exit, this
		// Agent, would connect it from the host: into the interface again.
		if exit, err := n.exit(info.Destination, func() uint64 { return 0 }); err == nil && exit.id == n.self.ID && r.ownExit(n) {
			return ErrHostLoop
		}
	}
	return nil
}

// NextHop returns the neighbor that carries traffic to destination, or local
// when this Agent delivers it.
func (r *Router) NextHop(networkID model.ID, destination netip.Addr) (next model.ID, local bool, err error) {
	return r.nextHop(networkID, destination, func() uint64 { return 0 })
}

// TCPNextHop is NextHop for a TCP connection, with its exit and equal-cost
// next hop chosen by the connection's flow hash.
func (r *Router) TCPNextHop(networkID model.ID, from, to netip.AddrPort) (next model.ID, local bool, err error) {
	return r.nextHop(networkID, to.Addr(), func() uint64 { return ippkt.TCPFlowHash(from, to) })
}

func (r *Router) nextHop(networkID model.ID, destination netip.Addr, flow func() uint64) (next model.ID, local bool, err error) {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return "", false, ErrNetwork
	}
	dest, err := n.exit(destination, flow)
	if err != nil {
		return "", false, err
	}
	if dest.id == n.self.ID {
		return "", true, nil
	}
	next, ok := n.next(dest.id, flow)
	if !ok {
		return "", false, ErrUnreachable
	}
	return next, false, nil
}

// TCPExit returns the Node a TCP connection from from to to leaves the
// network at now: the destination's host, or the gateway chosen for it.
func (r *Router) TCPExit(networkID model.ID, from, to netip.AddrPort) (model.ID, error) {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return "", ErrNetwork
	}
	dest, err := n.exit(to.Addr(), func() uint64 { return ippkt.TCPFlowHash(from, to) })
	if err != nil {
		return "", err
	}
	if dest.id != n.self.ID {
		if _, ok := n.costs[dest.id]; !ok {
			return "", ErrUnreachable
		}
	}
	return dest.id, nil
}

// TCPAdmits reports whether nodeID exists in networkID and still admits ip.
func (r *Router) TCPAdmits(networkID, nodeID model.ID, ip netip.Addr) bool {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return false
	}
	return n.admits(n.byNode[nodeID.Wire()], ip)
}

// AdmitsLocal reports whether this Agent's Node in networkID still admits ip.
func (r *Router) AdmitsLocal(networkID model.ID, ip netip.Addr) bool {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return false
	}
	return n.admits(n.byAddress[n.self.Address], ip)
}

// TCPConn is a TCP connection crossing the overlay as a stream: the Nodes
// owning its addresses, and the hops its SYN may still spend.
type TCPConn struct {
	Network, Source, Destination model.ID
	From, To                     netip.AddrPort
	Hops                         uint8
}

// TCPEnds returns the Nodes owning the addresses of a connection entering a
// stream here.
func (r *Router) TCPEnds(networkID model.ID, from, to netip.AddrPort) (source, destination model.ID, err error) {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return "", "", ErrNetwork
	}
	// Access packets were admitted by TCPIngress and transit packets by the
	// peer path, so the source only needs an owner here: this Node when it
	// may send for the address.
	owner := n.byAddress[n.self.Address]
	if !n.admits(owner, from.Addr()) {
		owner = n.sourceOwner(from.Addr())
	}
	if owner == nil {
		return "", "", ErrSource
	}
	exit, err := n.exit(to.Addr(), func() uint64 { return ippkt.TCPFlowHash(from, to) })
	if err != nil {
		return "", "", err
	}
	return owner.id, exit.id, nil
}

// TCPTimeExceeded answers the source of a stream whose hop limit ended here
// with ICMP Time Exceeded from this Node, quoting its SYN, as a router answers
// a packet whose TTL ends.
func (r *Router) TCPTimeExceeded(ctx context.Context, networkID model.ID, from, to netip.AddrPort, seq uint32) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	return r.timeExceeded(ctx, n, ippkt.SYNHeader(from, to, seq, 1))
}

// TCPRoute uses the same weighted/live table and address ownership as datagrams.
func (r *Router) TCPRoute(request TCPConn, ingress model.ID) (next model.ID, local bool, err error) {
	n := r.state.Load().networks[request.Network]
	if n == nil {
		return "", false, ErrNetwork
	}
	if ingress != "" && !n.peers[ingress] {
		return "", false, ErrPeer
	}
	source, dest := n.byNode[request.Source.Wire()], n.byNode[request.Destination.Wire()]
	if !n.admits(source, request.From.Addr()) || ingress != "" && (source.id == n.self.ID || !n.mayRelay(ingress, source)) {
		return "", false, ErrSource
	}
	if !n.admits(dest, request.To.Addr()) {
		return "", false, ErrDestination
	}
	if dest.id == n.self.ID {
		return "", true, nil
	}
	next, ok := n.next(dest.id, func() uint64 { return ippkt.TCPFlowHash(request.From, request.To) })
	if !ok {
		return "", false, ErrUnreachable
	}
	if request.Hops <= 1 {
		return "", false, wire.ErrHopLimit
	}
	if next == ingress {
		return "", false, ErrUnreachable
	}
	return next, false, nil
}

// TCPOutput sends packets of the local TCP stack. Its connections keep the
// original tuple, so packets toward other nodes leave as transit packets of
// their source's owner, on Edges that do not carry streams.
func (r *Router) TCPOutput(ctx context.Context, networkID model.ID, raw []byte) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	info, err := ippkt.InspectAddresses(raw)
	if err != nil {
		return err
	}
	self := n.byAddress[n.self.Address]
	if n.admits(self, info.Destination) {
		return r.deliver(ctx, networkID, raw)
	}
	flow := func() uint64 { info, _ := ippkt.InspectIP(raw); return info.Flow }
	dest, err := n.exit(info.Destination, flow)
	if err != nil {
		return err
	}
	source := self
	if !n.admits(source, info.Source) {
		source = n.sourceOwner(info.Source)
	}
	if source == nil {
		return ErrSource
	}
	if len(raw) > n.mtu {
		return r.oversize()
	}
	next, ok := n.next(dest.id, flow)
	if !ok {
		return ErrUnreachable
	}
	frame, err := wire.AppendOverlay(nil, wire.OverlayHeader{Network: networkID.Wire(), Source: source.wire, Destination: dest.wire, HopLimit: wire.DefaultHopLimit}, raw)
	if err != nil {
		return err
	}
	return r.send(ctx, networkID, next, frame)
}

// TCPOutputLocal applies the same destination ownership check for packet-buffer
// output, where flattening a host-GSO packet would discard its offload metadata.
func (r *Router) TCPOutputLocal(networkID model.ID, destination netip.Addr) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	if !n.admits(n.byAddress[n.self.Address], destination) {
		return ErrDestination
	}
	return nil
}

// TCPOutputBatch preserves local access packet order and ownership checks while
// allowing the TUN adapter to coalesce consecutive TCP segments with GRO.
func (r *Router) TCPOutputBatch(ctx context.Context, networkID model.ID, packets [][]byte) error {
	n := r.state.Load().networks[networkID]
	if n == nil {
		return ErrNetwork
	}
	var local [packetbuf.BatchSize][]byte
	count := 0
	var result error
	flush := func() {
		if count == 0 {
			return
		}
		if r.deliverBatch != nil {
			result = errors.Join(result, r.deliverBatch(ctx, networkID, local[:count]))
		} else {
			for _, raw := range local[:count] {
				result = errors.Join(result, r.deliver(ctx, networkID, raw))
			}
		}
		clear(local[:count])
		count = 0
	}
	for _, raw := range packets {
		info, err := ippkt.InspectAddresses(raw)
		if err != nil {
			flush()
			result = errors.Join(result, err)
			continue
		}
		if n.admits(n.byAddress[n.self.Address], info.Destination) {
			local[count] = raw
			count++
			if count == len(local) {
				flush()
			}
			continue
		}
		flush()
		result = errors.Join(result, r.TCPOutput(ctx, networkID, raw))
	}
	flush()
	return result
}

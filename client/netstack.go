package client

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/netstacklink"
	"github.com/eddiexyang/graphnet/internal/stackmtu"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// netstack stands in for a TUN interface. The embedding application's
// connections live in this user-space stack at the node's overlay address;
// its packets go to the data plane exactly as a TUN's would.
type netstack struct {
	configMu sync.Mutex
	config   tunnel.Config
	stack    *stack.Stack
	link     *netstacklink.Endpoint
	budget   *tcpBudget
	ctx      context.Context
	cancel   context.CancelFunc
	once     sync.Once
	portMu   sync.Mutex
	ports    map[uint16]struct{}
	nextPort uint16
	rawIP    atomic.Pointer[func([]byte) bool]
	// session sees every packet for the overlay address first; it consumes
	// those of the client's packet sessions.
	session    atomic.Pointer[func([]byte) bool]
	tcpSession atomic.Pointer[func(*stack.PacketBuffer) bool]
}

const (
	netstackQueue         = 1024
	netstackDefaultTCPBuf = 256 << 10
	netstackMaxRcvBuf     = 8 << 20
	netstackMaxSndBuf     = tcp.MaxBufferSize
)

func newNetstack(config tunnel.Config) (*netstack, error) {
	return newNetstackWithBudget(config, 0)
}

func newNetstackWithBudget(config tunnel.Config, budget uint64) (*netstack, error) {
	ctx, cancel := context.WithCancel(context.Background())
	n := &netstack{config: config, ctx: ctx, cancel: cancel}
	n.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	// After a retransmission timeout gVisor's RACK marks a lost tail lost,
	// but the pipe of the recovery it enters still counts the tail in
	// flight, so the connection sends two segments per timeout until the
	// tail is repaired. Without RACK the timeout's slow start repairs it;
	// SACK stays on for losses that leave data after them.
	recovery := tcpip.TCPRecovery(0)
	if err := n.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		n.Close()
		return nil, errors.New(err.String())
	}
	if budget > 0 {
		n.budget = newTCPBudget(n.stack, int64(budget))
	}
	n.link = netstacklink.New(netstackQueue, uint32(config.MTU))
	if err := n.stack.CreateNIC(1, n.link); err != nil {
		n.Close()
		return nil, errors.New(err.String())
	}
	address := config.Address.Addr()
	protocol := ipv4.ProtocolNumber
	if address.Is6() {
		protocol = ipv6.ProtocolNumber
	}
	if err := n.stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: protocol, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFromSlice(address.AsSlice()), PrefixLen: config.Address.Bits()}}, stack.AddressProperties{}); err != nil {
		n.Close()
		return nil, errors.New(err.String())
	}
	// Ephemeral ports stay below allocPort's range, which packet sessions
	// and dialed connections share.
	if err := n.stack.SetPortRange(16384, 32767); err != nil {
		n.Close()
		return nil, errors.New(err.String())
	}
	// Every destination goes to the data plane, which owns routing.
	n.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	return n, nil
}

func (n *netstack) Name() string { return "netstack" }
func (n *netstack) Configuration() tunnel.Config {
	n.configMu.Lock()
	defer n.configMu.Unlock()
	return n.config
}

// SetMTU implements tunnel.MTUSetter. The stack keeps its connections: their
// segments and packets follow the new MTU at once.
func (n *netstack) SetMTU(mtu int) error {
	n.configMu.Lock()
	defer n.configMu.Unlock()
	next := n.config
	next.MTU = mtu
	if err := next.Validate(); err != nil {
		return err
	}
	stackmtu.Set(n.stack, n.link, uint32(mtu))
	// Only the MTU changes: address() reads the address without the lock.
	n.config.MTU = mtu
	return nil
}
func (n *netstack) address() netip.Addr { return n.config.Address.Addr() }
func (n *netstack) protocol() tcpip.NetworkProtocolNumber {
	if n.address().Is6() {
		return ipv6.ProtocolNumber
	}
	return ipv4.ProtocolNumber
}

// A bound endpoint reserves a source port common to streams and packet TCP.
// Only the packet route connects the endpoint and starts a TCP handshake.
type boundTCP struct {
	tcpip.Endpoint
	queue    waiter.Queue
	port     uint16
	stackCtx context.Context
	budget   *tcpBudget
	release  func()
}

func (b *boundTCP) abortAndRelease() {
	b.budget.remove(b.Endpoint)
	b.Close()
	if b.release != nil {
		b.release()
	}
}

func (n *netstack) allocPort() (uint16, func(), error) {
	n.portMu.Lock()
	defer n.portMu.Unlock()
	const minPort, maxPort = 32768, 65535
	if n.ports == nil {
		n.ports = make(map[uint16]struct{})
		// Start anywhere in the range: a restarted node beginning at the same
		// port reuses the last run's tuples while far ends still hold them.
		n.nextPort = minPort + uint16(rand.IntN(maxPort-minPort+1))
	}
	for i := 0; i <= maxPort-minPort; i++ {
		p := n.nextPort
		if n.nextPort == maxPort {
			n.nextPort = minPort
		} else {
			n.nextPort++
		}
		if _, used := n.ports[p]; !used {
			n.ports[p] = struct{}{}
			return p, func() {
				n.portMu.Lock()
				delete(n.ports, p)
				n.portMu.Unlock()
			}, nil
		}
	}
	return 0, nil, errors.New("graphnet: no ephemeral source port available")
}

func (n *netstack) bindTCP(port uint16, release func()) (*boundTCP, error) {
	onceRelease := sync.OnceFunc(release)
	b := &boundTCP{port: port, stackCtx: n.ctx, budget: n.budget, release: onceRelease}
	endpoint, err := n.stack.NewEndpoint(tcp.ProtocolNumber, n.protocol(), &b.queue)
	if err != nil {
		onceRelease()
		return nil, errors.New(err.String())
	}
	b.Endpoint = endpoint
	if err := endpoint.Bind(fullAddress(netip.AddrPortFrom(n.address(), port))); err != nil {
		b.abortAndRelease()
		return nil, errors.New(err.String())
	}
	return b, nil
}

func (b *boundTCP) connect(ctx context.Context, destination netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		b.abortAndRelease()
		return nil, err
	}
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	b.queue.EventRegister(&entry)
	defer b.queue.EventUnregister(&entry)
	err := b.Connect(fullAddress(destination))
	if _, pending := err.(*tcpip.ErrConnectStarted); pending {
		select {
		case <-ctx.Done():
			b.abortAndRelease()
			return nil, ctx.Err()
		case <-ready:
			err = b.LastError()
		}
	}
	if err != nil {
		b.abortAndRelease()
		return nil, &net.OpError{Op: "connect", Net: "tcp", Addr: net.TCPAddrFromAddrPort(destination), Err: errors.New(err.String())}
	}
	b.budget.add(b.Endpoint)
	conn := gonet.NewTCPConn(&b.queue, b.Endpoint)
	go func() {
		closeEntry, closed := waiter.NewChannelEntry(waiter.EventHUp)
		b.queue.EventRegister(&closeEntry)
		defer b.queue.EventUnregister(&closeEntry)
		for {
			state := tcp.EndpointState(b.Endpoint.State())
			if state == tcp.StateClose || state == tcp.StateTimeWait || state == tcp.StateError {
				b.budget.remove(b.Endpoint)
				b.release()
				return
			}
			select {
			case <-b.stackCtx.Done():
				b.budget.remove(b.Endpoint)
				b.release()
				return
			case <-closed:
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	return conn, nil
}

// Read returns the next packet the stack sends, for the data plane.
func (n *netstack) Read(p []byte) (int, error) { return n.link.Read(n.ctx, p) }

// ReadOwnedOffloadBatch hands the access stack the original TCP payload.
// The byte view is for admission and for routes that still forward IP packets.
func (n *netstack) ReadOwnedOffloadBatch(buffers [][]byte, sizes, segmentSizes []int, owners []*stack.PacketBuffer) (int, error) {
	return n.link.ReadOwnedOffloadBatch(n.ctx, buffers, sizes, segmentSizes, owners)
}

func (n *netstack) setRawIPHandler(fn func([]byte) bool) {
	if fn == nil {
		n.rawIP.Store(nil)
		return
	}
	n.rawIP.Store(&fn)
}

// Write delivers a packet from the data plane to the stack.
func (n *netstack) Write(p []byte) (int, error) {
	if n.ctx.Err() != nil {
		return 0, tunnel.ErrUnavailable
	}
	if len(p) == 0 {
		return 0, nil
	}
	if fn := n.session.Load(); fn != nil && (*fn)(p) {
		return len(p), nil
	}
	if proto, ok := ipUpperProtocol(p); ok && proto != 6 && proto != 17 {
		if fn := n.rawIP.Load(); fn != nil && (*fn)(p) {
			return len(p), nil
		}
	}
	n.link.Write(p)
	return len(p), nil
}

// WriteTCPPacket delivers the local access stack's TCP output without
// flattening its packet buffer or splitting a coalesced segment.
func (n *netstack) WriteTCPPacket(packet *stack.PacketBuffer) error {
	if n.ctx.Err() != nil {
		return tunnel.ErrUnavailable
	}
	if fn := n.tcpSession.Load(); fn != nil && (*fn)(packet) {
		return nil
	}
	n.link.WriteTCPPacket(packet)
	return nil
}

// resetConnections aborts every connection of the stack and waits until the
// resets are sent. The far ends would keep the connections otherwise: once the
// data plane is gone, nothing answers for this address.
func (n *netstack) resetConnections(ctx context.Context) {
	endpoints := n.stack.RegisteredEndpoints()
	for i, endpoint := range endpoints {
		if i%(netstackQueue/2) == 0 && n.link.Flush(ctx) != nil { // the link drops what its queue cannot hold
			return
		}
		endpoint.Abort()
	}
	_ = n.link.Flush(ctx)
}

func (n *netstack) Close() error {
	n.once.Do(func() {
		n.cancel()
		n.link.Close()
		n.stack.Close()
	})
	return nil
}

func fullAddress(a netip.AddrPort) tcpip.FullAddress {
	return tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(a.Addr().AsSlice()), Port: a.Port()}
}

// tcpBudget bounds the receive and send buffers of a netstack's packet-mode
// TCP connections together. Updating the stack's range options caps gVisor's
// receive and send auto-tuning proactively without calling SetReceiveBufferSize
// before Connect (which would disable auto-tuning and shrink the SYN window
// scale). Existing connections above their share are clamped after Connect and
// restored once room opens again.
type tcpBudget struct {
	s          *stack.Stack
	limit      int64
	mu         sync.Mutex
	conns      map[tcpip.Endpoint]struct{}
	clampedRcv map[tcpip.Endpoint]bool
	clampedSnd map[tcpip.Endpoint]bool
}

func newTCPBudget(s *stack.Stack, limit int64) *tcpBudget {
	b := &tcpBudget{
		s:          s,
		limit:      limit,
		conns:      map[tcpip.Endpoint]struct{}{},
		clampedRcv: map[tcpip.Endpoint]bool{},
		clampedSnd: map[tcpip.Endpoint]bool{},
	}
	b.applyLimitsLocked(min(limit, int64(netstackMaxRcvBuf)), min(limit, int64(netstackMaxSndBuf)))
	return b
}

func (b *tcpBudget) applyLimitsLocked(rcvMax, sndMax int64) {
	clamp := func(v, ceiling int64) int64 {
		return max(int64(tcp.MinBufferSize), min(v, ceiling))
	}
	rcvMax = clamp(rcvMax, min(b.limit, int64(netstackMaxRcvBuf)))
	sndMax = clamp(sndMax, min(b.limit, int64(netstackMaxSndBuf)))
	rcvDef := min(int64(netstackDefaultTCPBuf), rcvMax)
	sndDef := min(int64(netstackDefaultTCPBuf), sndMax)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: int(rcvDef), Max: int(rcvMax)}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: int(sndDef), Max: int(sndMax)}
	_ = b.s.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
	_ = b.s.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
}

func (b *tcpBudget) add(ep tcpip.Endpoint) {
	if b == nil || ep == nil {
		return
	}
	b.mu.Lock()
	b.conns[ep] = struct{}{}
	b.rebalanceLocked()
	b.mu.Unlock()
}

func (b *tcpBudget) remove(ep tcpip.Endpoint) {
	if b == nil || ep == nil {
		return
	}
	b.mu.Lock()
	if _, ok := b.conns[ep]; ok {
		delete(b.conns, ep)
		delete(b.clampedRcv, ep)
		delete(b.clampedSnd, ep)
		b.rebalanceLocked()
	}
	b.mu.Unlock()
}

func (b *tcpBudget) rebalanceLocked() {
	n := int64(len(b.conns))
	rcvCap := min(b.limit, int64(netstackMaxRcvBuf))
	sndCap := min(b.limit, int64(netstackMaxSndBuf))
	if n == 0 {
		b.applyLimitsLocked(rcvCap, sndCap)
		return
	}
	baseShare := max(int64(tcp.MinBufferSize), b.limit/n)
	var excessRcv int64
	var belowRcv int64
	for ep := range b.conns {
		held := ep.SocketOptions().GetReceiveBufferSize()
		if q, err := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption); err == nil && int64(q)*2 > held {
			held = int64(q) * 2
		}
		if held > baseShare {
			excessRcv += held - baseShare
		} else {
			belowRcv++
		}
	}
	rcvShare := baseShare
	if belowRcv > 0 && excessRcv > 0 {
		avail := b.limit - (n-belowRcv)*baseShare - excessRcv
		if avail < 0 {
			avail = 0
		}
		rcvShare = max(int64(tcp.MinBufferSize), avail/belowRcv)
	}
	sndShare := baseShare
	b.applyLimitsLocked(rcvShare, sndShare)
	rcvTarget := min(rcvCap, rcvShare)
	sndTarget := min(sndCap, sndShare)
	for ep := range b.conns {
		if cur := ep.SocketOptions().GetReceiveBufferSize(); cur > rcvTarget {
			ep.SocketOptions().SetReceiveBufferSize(rcvTarget, true)
			b.clampedRcv[ep] = true
		} else if (b.clampedRcv[ep] || cur > netstackDefaultTCPBuf) && cur < rcvTarget {
			ep.SocketOptions().SetReceiveBufferSize(rcvTarget, true)
			b.clampedRcv[ep] = true
		}
		if cur := ep.SocketOptions().GetSendBufferSize(); cur > sndTarget {
			ep.SocketOptions().SetSendBufferSize(sndTarget, true)
			b.clampedSnd[ep] = true
		} else if (b.clampedSnd[ep] || cur > netstackDefaultTCPBuf) && cur < sndTarget {
			ep.SocketOptions().SetSendBufferSize(sndTarget, true)
			b.clampedSnd[ep] = true
		}
	}
}

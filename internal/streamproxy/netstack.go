package streamproxy

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/stackmtu"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const ConnectTimeout = 10 * time.Second

// Hold a full default TCP send window at ordinary access MTUs plus ACKs. A
// smaller packet-count queue can drop a local burst before socket backpressure.
const accessPacketQueue = 2048

// Engine owns only access-side TCP. output emits packets to the local TUN;
// open returns the graph's application byte stream.
type Engine struct {
	stack       *stack.Stack
	link        *channel.Endpoint
	ingress     *accessLink
	ctx         context.Context
	cancel      context.CancelFunc
	output      func([]byte) error
	outputBatch func([][]byte) error
	open        func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error)
	mu          sync.Mutex
	closed      bool
	conns       map[*accessConn]netip.Addr
	wg          sync.WaitGroup
	flowHook    atomic.Pointer[func(from, to netip.AddrPort, open bool)]
	// Connections reset because a later node refused them, or because this
	// node could not carry them on.
	refusedRemote atomic.Uint64
	refusedLocal  atomic.Uint64
}

// Refused reports the connections reset because a later node refused them
// and those reset because this node could not carry them on.
func (e *Engine) Refused() (remote, local uint64) {
	return e.refusedRemote.Load(), e.refusedLocal.Load()
}

// AbortUnadmitted resets any active local socket whose local host address is
// no longer admitted by this Node, leaving all other flows untouched.
func (e *Engine) AbortUnadmitted(admits func(netip.Addr) bool) {
	e.mu.Lock()
	var victims []*accessConn
	for c, localAddr := range e.conns {
		if !admits(localAddr) {
			victims = append(victims, c)
		}
	}
	e.mu.Unlock()
	for _, c := range victims {
		c.Abort()
	}
}

// SetFlowHook reports when an accepted connection starts and ends its relay.
func (e *Engine) SetFlowHook(hook func(from, to netip.AddrPort, open bool)) {
	e.flowHook.Store(&hook)
}

func (e *Engine) flow(from, to netip.AddrPort, open bool) {
	if hook := e.flowHook.Load(); hook != nil {
		(*hook)(from, to, open)
	}
}

// gVisor normalizes RXChecksumValidated from link capabilities during the
// synchronous NIC entry, discarding the packet's original flag. Serialize that
// entry and expose only this packet's verified state; subsequent TCP work owns
// its packet reference and checksum flag independently.
type accessLink struct {
	*channel.Endpoint
	mu        sync.Mutex
	validated atomic.Bool
	closed    atomic.Bool
	writeTCP  func(*stack.PacketBuffer) error
}

// Native TUN writes consume packet slices synchronously. hop.Keep the stack's
// reference through the callback instead of cloning it into a goroutine queue.
// Non-native access adapters retain channel's existing queued output.
func (l *accessLink) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	if l.writeTCP == nil {
		return l.Endpoint.WritePackets(packets)
	}
	for i, packet := range packets.AsSlice() {
		if l.closed.Load() {
			return i, &tcpip.ErrClosedForSend{}
		}
		if err := l.writeTCP(packet); err != nil {
			return i, &tcpip.ErrNoBufferSpace{}
		}
	}
	return packets.Len(), nil
}

func (l *accessLink) Close() {
	l.closed.Store(true)
	l.Endpoint.Close()
}

func (l *accessLink) Capabilities() stack.LinkEndpointCapabilities {
	capabilities := l.Endpoint.Capabilities()
	if l.validated.Load() {
		capabilities |= stack.CapabilityRXChecksumOffload
	}
	return capabilities
}

func (l *accessLink) GSOMaxSize() uint32 {
	if l.Endpoint.SupportedGSO() == stack.HostGSOSupported {
		// Native TUN admits/writes complete IP packets up to 65535 bytes.
		// channel's generic 32-KiB limit otherwise splits every large local
		// TCP write despite the kernel's available segmentation capability.
		return 65535
	}
	return l.Endpoint.GSOMaxSize()
}

func (l *accessLink) inject(p *stack.PacketBuffer) {
	l.mu.Lock()
	l.validated.Store(p.RXChecksumValidated)
	l.Endpoint.InjectInbound(p.NetworkProtocolNumber, p)
	l.validated.Store(false)
	l.mu.Unlock()
}

func NewEngine(parent context.Context, mtu int, output func([]byte) error, open func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error), batches ...func([][]byte) error) (*Engine, error) {
	var batch func([][]byte) error
	if len(batches) > 0 {
		batch = batches[0]
	}
	return newEngine(parent, mtu, output, open, batch, nil)
}

func NewOffloadEngine(parent context.Context, mtu int, output func([]byte) error, open func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error), outputGSO func(*stack.PacketBuffer) error) (*Engine, error) {
	if outputGSO == nil {
		return nil, errors.New("TCP offload callback is required")
	}
	return newEngine(parent, mtu, output, open, nil, outputGSO)
}

func newEngine(parent context.Context, mtu int, output func([]byte) error, open func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error), batch func([][]byte) error, outputGSO func(*stack.PacketBuffer) error) (*Engine, error) {
	if output == nil || open == nil {
		return nil, errors.New("TCP callbacks are required")
	}
	ctx, cancel := context.WithCancel(parent)
	e := &Engine{ctx: ctx, cancel: cancel, output: output, outputBatch: batch, open: open, conns: map[*accessConn]netip.Addr{}}
	e.stack = stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	// Access TCP remains on the local host. gVisor's SACK recovery can count
	// stale, out-of-window segments as pipe after a receiver shrinks its window,
	// preventing progress until each subsequent RTO. Use standard NewReno on
	// this local adapter; graph byte sockets retain the operating system stack.
	sack := tcpip.TCPSACKEnabled(false)
	if err := e.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sack); err != nil {
		cancel()
		e.stack.Close()
		return nil, errors.New(err.String())
	}
	// With SACK off, RACK cannot run and its flag also suppresses the
	// NewReno recovery branch. Select the matching loss-recovery algorithm
	// explicitly so duplicate ACKs can retransmit before the next RTO.
	recovery := tcpip.TCPRecovery(0)
	if err := e.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &recovery); err != nil {
		cancel()
		e.stack.Close()
		return nil, errors.New(err.String())
	}
	// This is a host-local TCP adapter, with the same transmit working set as
	// sing-tun's local stack. A WAN-sized queue can leave megabytes awaiting ACK
	// after the application receiver shrinks its window.
	sendBuffer := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 32 << 10, Max: 128 << 10}
	if err := e.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &sendBuffer); err != nil {
		cancel()
		e.stack.Close()
		return nil, errors.New(err.String())
	}
	// The receive side is local too: what the Agent has not read yet waits in
	// the sender's own socket, not here as well.
	receiveBuffer := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 256 << 10, Max: 1 << 20}
	if err := e.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &receiveBuffer); err != nil {
		cancel()
		e.stack.Close()
		return nil, errors.New(err.String())
	}
	e.link = channel.New(accessPacketQueue, uint32(mtu), "")
	e.ingress = &accessLink{Endpoint: e.link, writeTCP: outputGSO}
	if outputGSO != nil {
		e.link.SupportedGSOKind = stack.HostGSOSupported
	}
	if err := e.stack.CreateNIC(1, e.ingress); err != nil {
		cancel()
		e.link.Close()
		e.stack.Close()
		return nil, errors.New(err.String())
	}
	e.stack.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	e.stack.SetSpoofing(1, true)
	e.stack.SetPromiscuousMode(1, true)
	e.stack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(e.stack, receiveBuffer.Default, MaxHandshakes, e.forward).HandlePacket)
	if outputGSO == nil {
		e.wg.Add(1)
		go e.writePackets()
	}
	return e, nil
}

func (e *Engine) forward(request *tcp.ForwarderRequest) {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		request.Complete(true)
		return
	}
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()
	id := request.ID()
	from, to := netip.AddrPortFrom(addr(id.RemoteAddress), id.RemotePort), netip.AddrPortFrom(addr(id.LocalAddress), id.LocalPort)
	e.flow(from, to, true)
	var local *accessConn
	defer func() {
		// The stack may still be sending the last bytes and the FIN after the
		// relay closed the connection; their ACKs must keep reaching it.
		if local != nil {
			local.waitClosed(e.ctx)
		}
		e.flow(from, to, false)
	}()
	ctx, cancel := context.WithTimeout(e.ctx, ConnectTimeout)
	remote, err := e.open(ctx, from, to)
	cancel()
	if err != nil {
		// A SYN without a route or out of hops is dropped, not reset: the
		// client retransmits, or a hop already sent it ICMP Time Exceeded.
		reset := !errors.Is(err, ErrNoRoute) && !errors.Is(err, ErrHopLimit)
		request.Complete(reset)
		switch {
		case !reset:
		case errors.Is(err, ErrRefused):
			e.refusedRemote.Add(1)
		default:
			e.refusedLocal.Add(1)
		}
		return
	}
	defer remote.Close()
	var queue waiter.Queue
	endpoint, tcpErr := request.CreateEndpoint(&queue)
	request.Complete(tcpErr != nil)
	if tcpErr != nil {
		if abort, ok := remote.(Aborter); ok {
			abort.Abort()
		}
		return
	}
	local = &accessConn{TCPConn: gonet.NewTCPConn(&queue, endpoint), endpoint: endpoint, queue: &queue}
	e.mu.Lock()
	e.conns[local] = from.Addr()
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		delete(e.conns, local)
		e.mu.Unlock()
	}()
	Relay(e.ctx, local, remote)
}

func addr(a tcpip.Address) netip.Addr {
	if a.Len() == 4 {
		return netip.AddrFrom4(a.As4())
	}
	return netip.AddrFrom16(a.As16())
}
func tcpAddr(a netip.Addr) tcpip.Address {
	if a.Is4() {
		return tcpip.AddrFrom4(a.As4())
	}
	return tcpip.AddrFrom16(a.As16())
}

func (e *Engine) Inject(raw []byte) {
	protocol := ipv4.ProtocolNumber
	if raw[0]>>4 == 6 {
		protocol = ipv6.ProtocolNumber
	}
	// MakeWithData copies synchronously into an owned gVisor chunk. The TUN
	// reader can immediately reuse raw; an intermediate heap copy adds no owner.
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	p.NetworkProtocolNumber = protocol
	e.InjectOwned(p)
}

// InjectOwned consumes the reader's packet reference. Its storage and checksum
// state already belong to the stack, so asynchronous TCP processing is safe.
func (e *Engine) InjectOwned(p *stack.PacketBuffer) {
	e.reopen(p)
	e.ingress.inject(p)
	p.DecRef()
}

// reopen lets a SYN open a new connection while the stack still holds the
// previous one with the same addresses and ports in TIME-WAIT. The stack
// hands such a SYN only to a listening endpoint, and connections here are
// forwarded, not listened for: a client that reuses its port at once, as one
// binding a fixed port does, would get no answer until TIME-WAIT ends. A
// listening Linux socket accepts it; so does this end. The old endpoint's
// reset carries an acknowledgement the new SYN's sender cannot accept, so it
// discards the reset.
func (e *Engine) reopen(p *stack.PacketBuffer) {
	if id, protocol, ok := synID(p); ok {
		e.endTimeWait(protocol, id)
	}
}

// endTimeWait closes the endpoint of id if it is in TIME-WAIT, so a new
// connection can take the same addresses and ports.
func (e *Engine) endTimeWait(protocol tcpip.NetworkProtocolNumber, id stack.TransportEndpointID) {
	if ep, ok := e.stack.FindTransportEndpoint(protocol, tcp.ProtocolNumber, id, 1).(*tcp.Endpoint); ok && tcp.EndpointState(ep.State()) == tcp.StateTimeWait {
		ep.Abort()
	}
}

// synID returns the endpoint a TCP SYN without ACK is for, as the stack
// identifies it: local is the destination.
func synID(p *stack.PacketBuffer) (stack.TransportEndpointID, tcpip.NetworkProtocolNumber, bool) {
	var id stack.TransportEndpointID
	data := p.Data()
	first, ok := data.PullUp(1)
	if !ok {
		return id, 0, false
	}
	var raw, segment []byte
	var protocol tcpip.NetworkProtocolNumber
	switch first[0] >> 4 {
	case 4:
		if raw, ok = data.PullUp(header.IPv4MinimumSize); !ok || raw[9] != uint8(tcp.ProtocolNumber) || binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 {
			return id, 0, false
		}
		length := int(raw[0]&0xf) * 4
		if raw, ok = data.PullUp(length + header.TCPMinimumSize); !ok {
			return id, 0, false
		}
		protocol, segment = ipv4.ProtocolNumber, raw[length:]
		id.RemoteAddress, id.LocalAddress = tcpip.AddrFrom4Slice(raw[12:16]), tcpip.AddrFrom4Slice(raw[16:20])
	case 6:
		if raw, ok = data.PullUp(header.IPv6MinimumSize + header.TCPMinimumSize); !ok || raw[6] != uint8(tcp.ProtocolNumber) {
			return id, 0, false
		}
		protocol, segment = ipv6.ProtocolNumber, raw[header.IPv6MinimumSize:]
		id.RemoteAddress, id.LocalAddress = tcpip.AddrFrom16Slice(raw[8:24]), tcpip.AddrFrom16Slice(raw[24:40])
	default:
		return id, 0, false
	}
	if header.TCPFlags(segment[13])&(header.TCPFlagSyn|header.TCPFlagAck|header.TCPFlagRst) != header.TCPFlagSyn {
		return id, 0, false
	}
	id.RemotePort, id.LocalPort = binary.BigEndian.Uint16(segment[0:2]), binary.BigEndian.Uint16(segment[2:4])
	return id, protocol, true
}
func (e *Engine) SetMTU(mtu int) { stackmtu.Set(e.stack, e.link, uint32(mtu)) }

// Dial preserves the access TCP tuple, including for subnet destinations. Endpoint cleanup covers cancellation, bind and connect failures.
func (e *Engine) Dial(ctx context.Context, from, to netip.AddrPort) (Conn, error) {
	protocol := ipv4.ProtocolNumber
	if to.Addr().Is6() {
		protocol = ipv6.ProtocolNumber
	}
	var queue waiter.Queue
	endpoint, err := e.stack.NewEndpoint(tcp.ProtocolNumber, protocol, &queue)
	if err != nil {
		return nil, errors.New(err.String())
	}
	connected := false
	defer func() {
		if !connected {
			endpoint.Close()
		}
	}()
	entry, ready := waiter.NewChannelEntry(waiter.WritableEvents)
	queue.EventRegister(&entry)
	defer queue.EventUnregister(&entry)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// The client opened this connection with these ports, so the one before
	// it ended for the client: as Linux does for an outgoing connection with
	// tcp_tw_reuse, the tuple is taken over from a previous connection still
	// in TIME-WAIT here, which would otherwise refuse it for a minute.
	e.endTimeWait(protocol, stack.TransportEndpointID{LocalAddress: tcpAddr(from.Addr()), LocalPort: from.Port(), RemoteAddress: tcpAddr(to.Addr()), RemotePort: to.Port()})
	if err = endpoint.Bind(tcpip.FullAddress{NIC: 1, Addr: tcpAddr(from.Addr()), Port: from.Port()}); err != nil {
		return nil, errors.New(err.String())
	}
	err = endpoint.Connect(tcpip.FullAddress{NIC: 1, Addr: tcpAddr(to.Addr()), Port: to.Port()})
	if _, started := err.(*tcpip.ErrConnectStarted); started {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ready:
		}
		err = endpoint.LastError()
	}
	if err != nil {
		return nil, fmt.Errorf("connect TCP target: %s", err.String())
	}
	connected = true
	conn := &accessConn{TCPConn: gonet.NewTCPConn(&queue, endpoint), endpoint: endpoint, queue: &queue, onClose: func(c *accessConn) {
		e.mu.Lock()
		delete(e.conns, c)
		e.mu.Unlock()
	}}
	e.mu.Lock()
	e.conns[conn] = to.Addr()
	e.mu.Unlock()
	return conn, nil
}

type accessConn struct {
	*gonet.TCPConn
	endpoint tcpip.Endpoint
	queue    *waiter.Queue
	onClose  func(*accessConn)
	unhooked sync.Once
}

func (c *accessConn) Close() error {
	c.unhook()
	return c.TCPConn.Close()
}

func (c *accessConn) unhook() {
	c.unhooked.Do(func() {
		if c.onClose != nil {
			c.onClose(c)
		}
	})
}

// closedLinger bounds how long a closed connection's flow is kept for the
// stack to finish sending, as a host's FIN_WAIT timeout would.
const closedLinger = time.Minute

// waitClosed waits until the stack has finished a closed connection: its
// remaining bytes and FIN were acknowledged, or it was reset.
func (c *accessConn) waitClosed(ctx context.Context) {
	deadline := time.Now().Add(closedLinger)
	for {
		switch tcp.EndpointState(c.endpoint.State()) {
		case tcp.StateClose, tcp.StateTimeWait, tcp.StateError, tcp.StateInitial:
			return
		}
		if time.Now().After(deadline) {
			c.Abort()
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
}

// WaitClosed is waitClosed for connections dialed by Engine.Dial.
func (c *accessConn) WaitClosed(ctx context.Context) { c.waitClosed(ctx) }

func (c *accessConn) Abort() {
	c.unhook()
	if endpoint, ok := c.endpoint.(Aborter); ok {
		endpoint.Abort()
	}
}

func (e *Engine) writePackets() {
	defer e.wg.Done()
	var views [packetbuf.BatchSize]*buffer.View
	var packets [packetbuf.BatchSize][]byte
	for {
		p := e.link.ReadContext(e.ctx)
		if p == nil {
			return
		}
		count := 0
		for {
			// ToView transfers an independent owned view; retain it through the
			// output callback while releasing the packet's queue reference now.
			views[count] = p.ToView()
			packets[count] = views[count].AsSlice()
			p.DecRef()
			count++
			if e.outputBatch == nil || count == len(packets) {
				break
			}
			p = e.link.Read()
			if p == nil {
				break
			}
		}
		if e.outputBatch != nil {
			e.outputBatch(packets[:count])
		} else {
			e.output(packets[0])
		}
		for i := range count {
			views[i].Release()
			views[i], packets[i] = nil, nil
		}
	}
}
func (e *Engine) Close() error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	e.cancel()
	e.mu.Unlock()
	e.stack.Close()
	for _, endpoint := range e.stack.CleanupEndpoints() {
		endpoint.Abort()
	}
	e.ingress.Close()
	e.wg.Wait()
	e.stack.Wait()
	return nil
}

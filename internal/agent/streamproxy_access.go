package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/ippkt"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"github.com/eddiexyang/graphnet/internal/wire"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type runtimeTCP struct {
	offload     bool
	engine      *streamproxy.Engine
	fingerprint string
	flows       tcpFlows
}

type flowKey struct{ client, server netip.AddrPort }
type flowState struct {
	established bool
	since       time.Time
	// hops and seq describe a captured SYN: the hop limit its stream starts
	// with and the sequence number an ICMP error would quote.
	hops uint8
	seq  uint32
}

// tcpFlows lists connections the local TCP stack owns. Their packets go to the
// stack in both directions; every other TCP packet is forwarded unchanged.
type tcpFlows struct {
	mu        sync.Mutex
	flows     map[flowKey]flowState
	lastPurge time.Time
}

// A captured SYN the stack never accepted (for example at its connection
// limit) leaves a pending entry; it expires so later packets are forwarded.
const pendingFlowLifetime = time.Minute

func (f *tcpFlows) add(client, server netip.AddrPort, established bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	if f.flows == nil {
		f.flows = map[flowKey]flowState{}
	}
	if now.Sub(f.lastPurge) > pendingFlowLifetime {
		f.lastPurge = now
		for k, s := range f.flows {
			if !s.established && now.Sub(s.since) > pendingFlowLifetime {
				delete(f.flows, k)
			}
		}
	}
	key := flowKey{client, server}
	previous, ok := f.flows[key]
	if ok && previous.established && !established {
		return
	}
	// The stack accepting a captured SYN keeps what the SYN carried.
	f.flows[key] = flowState{established: established, since: now, hops: previous.hops, seq: previous.seq}
}

// addSYN records a captured SYN, pending until the stack accepts it.
func (f *tcpFlows) addSYN(client, server netip.AddrPort, hops uint8, seq uint32) {
	f.add(client, server, false)
	f.mu.Lock()
	defer f.mu.Unlock()
	if s, ok := f.flows[flowKey{client, server}]; ok && !s.established {
		s.hops, s.seq = hops, seq
		f.flows[flowKey{client, server}] = s
	}
}

// syn returns the hop limit and sequence number of the SYN that opened a
// connection, or zeros when none was captured.
func (f *tcpFlows) syn(client, server netip.AddrPort) (uint8, uint32) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s := f.flows[flowKey{client, server}]
	return s.hops, s.seq
}

func (f *tcpFlows) remove(client, server netip.AddrPort) {
	f.mu.Lock()
	delete(f.flows, flowKey{client, server})
	f.mu.Unlock()
}
func (f *tcpFlows) has(source, destination netip.AddrPort) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, key := range [2]flowKey{{source, destination}, {destination, source}} {
		if s, ok := f.flows[key]; ok && (s.established || time.Since(s.since) <= pendingFlowLifetime) {
			return true
		}
	}
	return false
}

// captureTCP chooses the carriage per Edge. A connection is terminated here
// only when the Edge toward its destination carries streams; otherwise its
// packets are forwarded as they are. next is empty when not yet routed.
func (r *DataPlane) captureTCP(state *runtimeState, network model.ID, raw []byte, next model.ID) bool {
	fromTUN := next == ""
	tcp := state.tcp[network]
	if tcp == nil {
		return false
	}
	source, destination, flags, ok := ippkt.TCPFlow(raw)
	if !ok {
		return false
	}
	if tcp.flows.has(source, destination) {
		return true
	}
	if flags&(ippkt.TCPSyn|ippkt.TCPAck|ippkt.TCPRst) != ippkt.TCPSyn {
		return false
	}
	if next == "" {
		hop, local, err := state.router.TCPNextHop(network, source, destination)
		if err != nil || local {
			return false
		}
		next = hop
	}
	if !state.edges.StreamCarrier(network, next) {
		return false
	}
	// A SYN from the local TUN is at its source, which spends no hop in the
	// packet path; a transit SYN already spent this Node's. Either way the
	// stream carries the hop limit the next relay would see.
	hops := ippkt.IPHopLimit(raw)
	if fromTUN {
		hops = uint8(min(int(hops)+1, 255))
	}
	seq, _ := ippkt.TCPSeq(raw)
	tcp.flows.addSYN(source, destination, hops, seq)
	return true
}

// interceptTCP takes transit TCP that should enter a stream on its next Edge.
func (r *DataPlane) interceptTCP(network model.ID, raw []byte, next model.ID) bool {
	state := r.state.Load()
	if state == nil || !r.captureTCP(state, network, raw, next) {
		return false
	}
	state.tcp[network].engine.Inject(raw)
	return true
}

// forwardTCP sends access TCP that stays a packet on its next Edge. Kernel GSO
// packets are split and partial checksums completed first.
func (r *DataPlane) forwardTCP(state *runtimeState, network model.ID, raw []byte, segmentSize int, whole bool) error {
	if whole {
		return state.router.FromTunnel(r.ctx, network, raw)
	}
	mss := 65535
	if segmentSize > 0 {
		if header, ok := ippkt.TCPHeaderLength(raw); ok && segmentSize > header {
			mss = segmentSize - header
		}
	}
	var segments [][]byte
	err := ippkt.SegmentTCP(raw, mss, func(segment []byte) error {
		segments = append(segments, segment)
		return nil
	})
	if err != nil {
		return err
	}
	for start := 0; start < len(segments); start += packetbuf.BatchSize {
		err = errors.Join(err, state.router.FromTunnelBatch(r.ctx, network, segments[start:min(start+packetbuf.BatchSize, len(segments))]))
	}
	return err
}

// Endpoint refreshes, MTU changes, topology edits, cipher rotations and
// subnet/route updates preserve the access TCP stack; only changes to this
// Node's own overlay identity or CIDR recreate it.
func tcpFingerprint(cfg model.NetworkConfig) string {
	raw, _ := json.Marshal(struct {
		Self struct {
			ID      model.ID
			Address netip.Addr
		}
		CIDR netip.Prefix
	}{struct {
		ID      model.ID
		Address netip.Addr
	}{cfg.Self.ID, cfg.Self.Address}, cfg.CIDR})
	return string(raw)
}

func (r *DataPlane) newTCP(network model.ID, fingerprint string, mtu int, offload bool) (*runtimeTCP, error) {
	var engine *streamproxy.Engine
	var err error
	output := func(raw []byte) error {
		state := r.state.Load()
		if state == nil || state.tcp[network] == nil || state.tcp[network].engine != engine {
			return net.ErrClosed
		}
		return state.router.TCPOutput(r.ctx, network, raw)
	}
	open := func(ctx context.Context, from, to netip.AddrPort) (streamproxy.Conn, error) {
		state := r.state.Load()
		if state == nil || state.tcp[network] == nil || state.tcp[network].engine != engine {
			return nil, net.ErrClosed
		}
		hops, seq := state.tcp[network].flows.syn(from, to)
		request, err := tcpRequest(state.router, network, from, to, hops, seq)
		if err != nil {
			if noRoute(err) {
				err = fmt.Errorf("%w: %w", streamproxy.ErrNoRoute, err)
			}
			return nil, err
		}
		return r.openAccessTCP(ctx, request)
	}
	batch := func(packets [][]byte) error {
		state := r.state.Load()
		if state == nil || state.tcp[network] == nil || state.tcp[network].engine != engine {
			return net.ErrClosed
		}
		return state.router.TCPOutputBatch(r.ctx, network, packets)
	}
	if offload {
		engine, err = streamproxy.NewOffloadEngine(r.ctx, mtu, output, open, func(p *stack.PacketBuffer) error {
			state := r.state.Load()
			if state == nil || state.tcp[network] == nil || state.tcp[network].engine != engine {
				return net.ErrClosed
			}
			var destination netip.Addr
			switch p.NetworkProtocolNumber {
			case ipv4.ProtocolNumber:
				destination = netip.AddrFrom4(header.IPv4(p.NetworkHeader().Slice()).DestinationAddress().As4())
			case ipv6.ProtocolNumber:
				destination = netip.AddrFrom16(header.IPv6(p.NetworkHeader().Slice()).DestinationAddress().As16())
			default:
				return forwarding.ErrDestination
			}
			if state.router.TCPOutputLocal(network, destination) != nil {
				// Toward another node over an Edge without streams: send
				// ordinary MTU-sized packets with complete checksums.
				view := p.ToView()
				defer view.Release()
				mss := 65535
				if p.GSOOptions.Type != stack.GSONone && p.GSOOptions.MSS > 0 {
					mss = int(p.GSOOptions.MSS)
				}
				return ippkt.SegmentTCP(view.AsSlice(), mss, func(segment []byte) error {
					return state.router.TCPOutput(r.ctx, network, segment)
				})
			}
			device := state.devices[network]
			if device == nil || device.failure.Load() != nil {
				return tunnel.ErrUnavailable
			}
			writer, ok := device.Device.(tunnel.TCPPacketWriter)
			if !ok {
				return tunnel.ErrUnavailable
			}
			err := writer.WriteTCPPacket(p)
			if errors.Is(err, tunnel.ErrUnavailable) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed) {
				r.failTunnel(network, device, err)
			}
			return err
		})
	} else {
		engine, err = streamproxy.NewEngine(r.ctx, mtu, output, open, batch)
	}
	if err != nil {
		return nil, err
	}
	tcp := &runtimeTCP{engine: engine, fingerprint: fingerprint, offload: offload}
	engine.SetFlowHook(func(from, to netip.AddrPort, open bool) {
		if open {
			tcp.flows.add(from, to, true)
		} else {
			tcp.flows.remove(from, to)
		}
	})
	return tcp, nil
}

func (r *DataPlane) accessPacket(state *runtimeState, ctx context.Context, network model.ID, raw []byte) error {
	if ippkt.IsTCP(raw) && state.router.TCPIngress(network, raw) == nil && r.captureTCP(state, network, raw, "") {
		state.tcp[network].engine.Inject(raw)
		return nil
	}
	return state.router.FromTunnel(ctx, network, raw)
}

// waitStreams waits while the Edge to next carries streams but they are
// moving between its Links, which leaves them no Link for a moment.
func waitStreams(ctx context.Context, state *runtimeState, network, next model.ID) {
	for !state.edges.StreamsAvailable(network, next) && state.edges.StreamCarrier(network, next) && ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// OpenEmbeddedTCP opens a routed byte stream when the first Edge carries
// streams. A nil stream and nil error leave the connection on the packet path.
func (r *DataPlane) OpenEmbeddedTCP(ctx context.Context, network model.ID, from, to netip.AddrPort) (streamproxy.Conn, error) {
	state := r.state.Load()
	if state == nil {
		return nil, net.ErrClosed
	}
	if !r.options.Embedded || !from.Addr().IsValid() || state.selfAddress[network] != from.Addr() {
		return nil, forwarding.ErrSource
	}
	next, local, err := state.router.TCPNextHop(network, from, to)
	// A route can exist before the Link to its next hop is up, and briefly
	// disappear while link state converges. Until a Link decides the
	// carriage, a SYN sent as packets would only be lost and retransmitted a
	// second later: wait for streams or a packet-only Link.
	for wait := 10 * time.Millisecond; errors.Is(err, forwarding.ErrUnreachable) || err == nil && !local && !state.edges.StreamCarrier(network, next) && !state.edges.PacketsOnly(network, next); wait = min(2*wait, embeddedRetryMin) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-r.ctx.Done():
			return nil, net.ErrClosed
		case <-time.After(wait):
		}
		if state = r.state.Load(); state == nil {
			return nil, net.ErrClosed
		}
		next, local, err = state.router.TCPNextHop(network, from, to)
	}
	if err != nil || local || !state.edges.StreamCarrier(network, next) {
		return nil, nil
	}
	request, err := tcpRequest(state.router, network, from, to, 0, 0)
	if err != nil {
		return nil, err
	}
	// A kernel's SYN that finds no route is dropped and retransmitted; an
	// embedded dial has no retransmission, so it retries here until the path
	// exists or its context ends.
	delay := embeddedRetryMin
	for {
		conn, err := r.openAccessTCP(ctx, request)
		if err == nil || !errors.Is(err, streamproxy.ErrNoRoute) {
			return conn, err
		}
		select {
		case <-ctx.Done():
			return nil, err
		case <-r.ctx.Done():
			return nil, err
		case <-time.After(delay):
		}
		delay = min(2*delay, embeddedRetryMax)
	}
}

// An embedded dial without a path retries from embeddedRetryMin, doubling to
// embeddedRetryMax, as a kernel's SYN retransmission would.
const (
	embeddedRetryMin = 100 * time.Millisecond
	embeddedRetryMax = time.Second
)

func (r *DataPlane) openAccessTCP(ctx context.Context, request streamproxy.Request) (streamproxy.Conn, error) {
	// A session survives route changes and failed relays when all hops support it.
	conn, err := r.startSession(ctx, request)
	if conn == nil && err == nil {
		conn, err = r.openTCP(ctx, request, "")
	}
	if err != nil && noRoute(err) {
		err = fmt.Errorf("%w: %w", streamproxy.ErrNoRoute, err)
	}
	return conn, err
}

// tcpRequest describes a connection entering a stream here. hops is what the
// first relay may still spend, as the IP hop limit its SYN would carry there;
// zero uses the default for a connection without a SYN (an embedded dial).
func tcpRequest(router *forwarding.Router, network model.ID, from, to netip.AddrPort, hops uint8, seq uint32) (streamproxy.Request, error) {
	source, destination, err := router.TCPEnds(network, from, to)
	if err != nil {
		return streamproxy.Request{}, err
	}
	if hops == 0 {
		hops = wire.DefaultHopLimit
	}
	request := streamproxy.Request{Network: network, Source: source, Destination: destination, From: from, To: to, Hops: hops, Seq: seq}
	return request, request.Validate()
}

// tcpConn is what forwarding routes of a stream request.
func tcpConn(r streamproxy.Request) forwarding.TCPConn {
	return forwarding.TCPConn{Network: r.Network, Source: r.Source, Destination: r.Destination, From: r.From, To: r.To, Hops: r.Hops}
}

func (r *DataPlane) openTCP(ctx context.Context, request streamproxy.Request, ingress model.ID) (streamproxy.Conn, error) {
	state := r.state.Load()
	if state == nil {
		return nil, net.ErrClosed
	}
	next, local, err := state.router.TCPRoute(tcpConn(request), ingress)
	if err != nil {
		return nil, r.hopLimit(ctx, state, request, err)
	}
	if !local {
		waitStreams(ctx, state, request.Network, next)
	}
	if local && snatDestination(state, request.Network, request.To.Addr()) {
		return r.dialSNAT(ctx, state, request.Network, request.To)
	}
	if local || !state.edges.StreamsAvailable(request.Network, next) {
		// The connection leaves the stream here: either it is delivered on this
		// node, or its next Edge forwards packets. The local stack keeps the tuple.
		tcp := state.tcp[request.Network]
		if tcp == nil {
			return nil, net.ErrClosed
		}
		tcp.flows.add(request.From, request.To, true)
		conn, err := tcp.engine.Dial(ctx, request.From, request.To)
		if err != nil {
			tcp.flows.remove(request.From, request.To)
			return nil, err
		}
		return &flowConn{Conn: conn, done: sync.OnceFunc(func() { tcp.flows.remove(request.From, request.To) })}, nil
	}
	s, err := state.edges.OpenStream(ctx, request.Network, next)
	if err != nil {
		return nil, err
	}
	request.Hops--
	err = streamproxy.During(ctx, s, func() error {
		if err := streamproxy.WriteRequest(s, request); err != nil {
			return err
		}
		var response [1]byte
		if _, err := io.ReadFull(s, response[:]); err != nil {
			return err
		}
		if response[0] != 0 {
			return streamproxy.ResponseError(response[0])
		}
		return nil
	})
	if err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// dialSNAT connects to an external SNAT destination with the host kernel's TCP
// stack instead of the userspace access stack.
func (r *DataPlane) dialSNAT(ctx context.Context, state *runtimeState, netID model.ID, to netip.AddrPort) (streamproxy.Conn, error) {
	network := "tcp4"
	if to.Addr().Is6() {
		network = "tcp6"
	}
	dial := r.options.snatDial
	if dial == nil {
		if err := checkSNATRoute(state, netID, to.Addr()); err != nil {
			return nil, err
		}
		var d net.Dialer
		dial = d.DialContext
	}
	conn, err := dial(ctx, network, to.String())
	if err != nil {
		return nil, err
	}
	if r.options.snatDial == nil {
		var local netip.Addr
		switch a := conn.LocalAddr().(type) {
		case *net.TCPAddr:
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				local = ip.Unmap()
			}
		default:
			if ap, err := netip.ParseAddrPort(a.String()); err == nil {
				local = ap.Addr().Unmap()
			}
		}
		if !allowedSNATLocalAddr(state, netID, local, to.Addr()) {
			if tcp, ok := conn.(lingerer); ok {
				_ = tcp.SetLinger(0)
			}
			_ = conn.Close()
			return nil, forwarding.ErrDestination
		}
	}
	return &snatConn{Conn: conn.(streamproxy.Conn)}, nil
}

type snatConn struct {
	streamproxy.Conn
	buf []byte
}

func (c *snatConn) Abort() {
	if tcp, ok := c.Conn.(lingerer); ok {
		_ = tcp.SetLinger(0)
	}
	_ = c.Conn.Close()
}

func (c *snatConn) ReadInto(dst io.Writer) (int, error) {
	if c.buf == nil {
		c.buf = make([]byte, 64<<10)
	}
	n, err := c.Conn.Read(c.buf[:streamproxy.RoomOf(dst, len(c.buf))])
	if n > 0 {
		_, _ = dst.Write(c.buf[:n])
	}
	return n, err
}

// flowConn releases its flow entry when the relay closes the connection.
type flowConn struct {
	streamproxy.Conn
	done func()
}

func (c *flowConn) Close() error {
	err := c.Conn.Close()
	// Keep the flow until the stack has sent its last bytes and FIN.
	if closing, ok := c.Conn.(closeWaiter); ok {
		go func() {
			closing.WaitClosed(context.Background())
			c.done()
		}()
		return err
	}
	c.done()
	return err
}
func (c *flowConn) Abort() {
	if conn, ok := c.Conn.(streamproxy.Aborter); ok {
		conn.Abort()
	}
}

// ReadFrom and ReadInto keep the stack connection's direct copies, which
// write a session's bytes into the stack and read the stack's bytes into
// stream frames without an intermediate buffer.
func (c *flowConn) ReadFrom(src io.Reader) (int64, error) {
	if conn, ok := c.Conn.(io.ReaderFrom); ok {
		return conn.ReadFrom(src)
	}
	return io.Copy(struct{ io.Writer }{c.Conn}, src)
}

func (c *flowConn) ReadInto(dst io.Writer) (int, error) {
	if conn, ok := c.Conn.(hop.ReaderInto); ok {
		return conn.ReadInto(dst)
	}
	buf := make([]byte, streamproxy.RoomOf(dst, 64<<10))
	n, err := c.Conn.Read(buf)
	if n > 0 {
		dst.Write(buf[:n])
	}
	return n, err
}

func (r *DataPlane) acceptTCP(parent context.Context, network, remote model.ID, s hop.Hop) {
	ctx, cancel := context.WithTimeout(parent, streamproxy.ConnectTimeout)
	defer cancel()
	var target streamproxy.Conn
	var request streamproxy.Request
	err := streamproxy.During(ctx, s, func() error {
		var err error
		request, err = streamproxy.ReadRequest(s)
		if err != nil {
			return err
		}
		if request.Network != network {
			return errors.New("stream network disagrees with authenticated channel")
		}
		if request.Resumable() {
			return nil
		}
		target, err = r.openTCP(ctx, request, remote)
		if err != nil {
			status := byte(wire.ProxyRefused)
			if errors.Is(err, streamproxy.ErrHopLimit) {
				status = wire.ProxyHopLimit
			}
			s.Write([]byte{status})
			return err
		}
		_, err = s.Write([]byte{0})
		return err
	})
	if err == nil && request.Resumable() {
		r.acceptChain(parent, ctx, network, remote, s, request)
		return
	}
	if target != nil {
		defer target.Close()
	}
	if err != nil {
		return
	}
	streamproxy.Relay(parent, s, target)
}

// hopLimit answers the source of a stream whose hop limit ended at this relay
// with ICMP Time Exceeded, and reports it as ErrHopLimit; other errors pass.
func (r *DataPlane) hopLimit(ctx context.Context, state *runtimeState, request streamproxy.Request, err error) error {
	if !errors.Is(err, wire.ErrHopLimit) {
		return err
	}
	_ = state.router.TCPTimeExceeded(ctx, request.Network, request.From, request.To, request.Seq)
	return streamproxy.ErrHopLimit
}

// Optional capabilities of the local stack's connections.
type (
	// lingerer sets SO_LINGER, so that a close with unsent data resets.
	lingerer interface{ SetLinger(seconds int) error }
	// closeWaiter waits until the connection finished closing.
	closeWaiter interface{ WaitClosed(context.Context) }
)

package netstacklink

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Endpoint is a channel endpoint with host GSO. gVisor reads checksum
// capabilities at NIC ingress, so injection is serialized and only packets
// from the local TCP offload path skip verification.
type Endpoint struct {
	*channel.Endpoint
	mu       sync.Mutex
	verified atomic.Bool

	// A packet is done when the reader that took it comes back for the next.
	queued, taken, done atomic.Uint64
}

// New returns an Endpoint queueing up to queue outbound packets.
func New(queue int, mtu uint32) *Endpoint {
	e := &Endpoint{Endpoint: channel.New(queue, mtu, "")}
	e.SupportedGSOKind = stack.HostGSOSupported
	return e
}

func (e *Endpoint) Capabilities() stack.LinkEndpointCapabilities {
	caps := e.Endpoint.Capabilities()
	if e.verified.Load() {
		caps |= stack.CapabilityRXChecksumOffload
	}
	return caps
}

func (e *Endpoint) inject(protocol tcpip.NetworkProtocolNumber, packet *stack.PacketBuffer, verified bool) {
	e.mu.Lock()
	e.verified.Store(verified)
	e.Endpoint.InjectInbound(protocol, packet)
	e.verified.Store(false)
	e.mu.Unlock()
}

// WritePackets implements stack.LinkEndpoint.
func (e *Endpoint) WritePackets(packets stack.PacketBufferList) (int, tcpip.Error) {
	n, err := e.Endpoint.WritePackets(packets)
	e.queued.Add(uint64(n))
	return n, err
}

// Next returns the next packet for the reader, of which there is one.
func (e *Endpoint) Next(ctx context.Context) *stack.PacketBuffer {
	e.done.Store(e.taken.Load())
	packet := e.ReadContext(ctx)
	if packet != nil {
		e.taken.Add(1)
	}
	return packet
}

// Flush waits until the reader is done with every packet the stack sent
// before the call.
func (e *Endpoint) Flush(ctx context.Context) error {
	for sent := e.queued.Load(); e.done.Load() < sent; {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
	return nil
}

// Read copies the next packet the stack sends into p.
func (e *Endpoint) Read(ctx context.Context, p []byte) (int, error) {
	packet := e.Next(ctx)
	if packet == nil {
		return 0, net.ErrClosed
	}
	defer packet.DecRef()
	return copyPacketViews(p, packet)
}

// ReadOwnedOffloadBatch reads the next packet the stack sends. For a TCP
// segment with host GSO it also hands over the original packet in owners, so
// the access stack takes its payload without a copy.
func (e *Endpoint) ReadOwnedOffloadBatch(ctx context.Context, buffers [][]byte, sizes, segmentSizes []int, owners []*stack.PacketBuffer) (int, error) {
	packet := e.Next(ctx)
	if packet == nil {
		return 0, net.ErrClosed
	}
	defer packet.DecRef()
	size, err := copyPacketViews(buffers[0], packet)
	if err != nil {
		return 0, err
	}
	sizes[0], segmentSizes[0], owners[0] = size, 0, nil
	gso := packet.GSOOptions
	if gso.Type == stack.GSOTCPv4 || gso.Type == stack.GSOTCPv6 {
		if gso.MSS > 0 && packet.Data().Size() > int(gso.MSS) {
			segmentSizes[0] = packet.HeaderSize() + int(gso.MSS)
		}
		inbound := packet.CloneToInbound()
		inbound.NetworkProtocolNumber = packet.NetworkProtocolNumber
		// The metadata comes from the local TCP stack, not the wire.
		inbound.RXChecksumValidated = gso.NeedsCsum
		owners[0] = inbound
	}
	return 1, nil
}

// Write delivers an IP packet from the data plane to the stack.
func (e *Endpoint) Write(p []byte) {
	protocol := ipv4.ProtocolNumber
	if p[0]>>4 == 6 {
		protocol = ipv6.ProtocolNumber
	}
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
	e.inject(protocol, packet, false)
	packet.DecRef()
}

// WriteTCPPacket delivers the local access stack's TCP output without
// flattening its packet buffer or splitting a coalesced segment.
func (e *Endpoint) WriteTCPPacket(packet *stack.PacketBuffer) {
	inbound := packet.CloneToInbound()
	defer inbound.DecRef()
	// Host GSO output carries a partial checksum in this in-process handoff.
	e.inject(packet.NetworkProtocolNumber, inbound, packet.GSOOptions.NeedsCsum)
}

func copyPacketViews(dst []byte, packet *stack.PacketBuffer) (int, error) {
	if len(dst) < packet.Size() {
		return 0, io.ErrShortBuffer
	}
	views, offset := packet.AsViewList()
	var copied int
	for view := views.Front(); view != nil; view = view.Next() {
		chunk := view.AsSlice()
		if offset >= len(chunk) {
			offset -= len(chunk)
			continue
		}
		copied += copy(dst[copied:], chunk[offset:])
		offset = 0
	}
	return copied, nil
}

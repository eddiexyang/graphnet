// Package stackmtu changes the MTU of a gVisor stack under its connections.
package stackmtu

import (
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

// Set resizes a stack's link under its connections. A TCP connection keeps
// the segment size it began with until it learns of a smaller path MTU, and
// the stack fragments what no longer fits, with the same ID in every packet
// as they are marked "don't fragment": the receiver joins fragments of
// different packets, and the connection stalls. So each is told, as an ICMP
// "packet too big" would.
func Set(s *stack.Stack, link stack.LinkEndpoint, mtu uint32) {
	if mtu >= link.MTU() {
		link.SetMTU(mtu)
		return
	}
	// Before the link shrinks, so that none sends a fragment, and after it for
	// the connections made meanwhile.
	tellPacketTooBig(s, mtu)
	link.SetMTU(mtu)
	tellPacketTooBig(s, mtu)
}

func tellPacketTooBig(s *stack.Stack, mtu uint32) {
	for _, registered := range s.RegisteredEndpoints() {
		endpoint, ok := registered.(*tcp.Endpoint)
		if !ok {
			continue
		}
		info, ok := endpoint.Info().(*stack.TransportEndpointInfo)
		if !ok {
			continue
		}
		network := mtu - header.IPv4MinimumSize
		if info.ID.LocalAddress.Len() == header.IPv6AddressSize {
			network = mtu - header.IPv6MinimumSize
		}
		endpoint.HandleError(packetTooBig(network), nil)
	}
}

// packetTooBig tells a transport endpoint the largest IP payload its path
// carries.
type packetTooBig uint32

func (packetTooBig) Origin() tcpip.SockErrOrigin    { return tcpip.SockExtErrorOriginLocal }
func (packetTooBig) Type() uint8                    { return 0 }
func (packetTooBig) Code() uint8                    { return 0 }
func (m packetTooBig) Info() uint32                 { return uint32(m) }
func (packetTooBig) Kind() stack.TransportErrorKind { return stack.PacketTooBigTransportError }

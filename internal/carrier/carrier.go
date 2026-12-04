// Package carrier carries bounded messages between peers over UDP, TCP,
// WebSocket and QUIC, without encryption or overlay routing. Every carrier
// preserves message boundaries.
package carrier

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"net/url"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// Send consumes its input synchronously and never retains it. Receive transfers
// ownership of a fresh message to the caller, which may mutate it.
type Conn interface {
	Send(context.Context, []byte) error
	Receive(context.Context) ([]byte, error)
	Close() error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
}

// Optional Conn capabilities. Only some carriers have them; callers check
// for them by these names.
type (
	// WriteBacklog is a connection over a kernel TCP socket whose unsent-byte
	// bound can be lifted when byte streams share the connection.
	WriteBacklog interface{ UseKernelWriteBacklog() error }
	// ReceiveWindowed reports the receive buffer of its connection, when
	// known.
	ReceiveWindowed interface{ ReceiveWindow() (int, bool) }
	// Lossy is a connection whose messages may be lost or reordered.
	Lossy interface{ Unreliable() bool }
	// Authenticatable learns when a peer handshake on it completed.
	Authenticatable interface{ Authenticated() }
	// Keepalive learns when an authenticated message arrived on it.
	Keepalive interface{ Alive() }
	// LocalHeaderKey and PeerHeaderKey take the keys that mask message
	// headers.
	LocalHeaderKey interface{ SetLocalPublicKey(ed25519.PublicKey) }
	PeerHeaderKey  interface{ SetPeerPublicKey(ed25519.PublicKey) }
	// BatchSender sends several messages in one call.
	BatchSender interface {
		SendBatch(context.Context, [][]byte) error
	}
	// FramedBatchSender sends messages already framed in one buffer: each
	// is preceded by its 4-byte length.
	FramedBatchSender interface {
		SendFramedBatch(context.Context, []byte) error
	}
	// BatchReceiver receives several messages in one call.
	BatchReceiver interface {
		ReceiveBatch(context.Context) ([][]byte, error)
	}
	// OwnedBatchReceiver receives several messages in pooled buffers whose
	// ownership passes to the caller.
	OwnedBatchReceiver interface {
		ReceiveOwnedBatch(context.Context) ([]*packetbuf.Buffer, error)
	}
	// buffersWriter writes several buffers in one call, as net.Buffers does
	// on a socket.
	buffersWriter interface {
		WriteBuffers(net.Buffers) (int64, error)
	}
)

// DialAddress pins a DNS answer for the endpoint URL u at the socket layer.
// Callers keep u for HTTP authority, TLS SNI and certificate verification.
// An invalid target retains ordinary hostname resolution.
func DialAddress(u *url.URL, family int, target netip.Addr) (string, error) {
	if family != 4 && family != 6 {
		return "", errors.New("invalid endpoint family")
	}
	if !target.IsValid() {
		return u.Host, nil
	}
	if target.Is4In6() || (target.Zone() != "" && !target.IsLinkLocalUnicast()) || target.IsUnspecified() || target.IsMulticast() || target.Is4() != (family == 4) {
		return "", errors.New("invalid endpoint target address")
	}
	if literal, err := netip.ParseAddr(u.Hostname()); err == nil && literal.WithZone("") != target.WithZone("") {
		return "", errors.New("cannot override a literal endpoint")
	}
	return net.JoinHostPort(target.String(), u.Port()), nil
}

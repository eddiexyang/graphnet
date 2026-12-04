// Package carrier carries the frames of Links between peers over UDP, TCP,
// WebSocket and QUIC, and routes received frames to their Link by index. It
// neither encrypts nor routes overlay packets.
package carrier

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// Conn is one Link's frames on a carrier connection. Send writes one whole
// frame, header included, and never retains it. ReceiveOwnedBatch returns at
// least one whole frame of this Link, header included, and passes the
// buffers' ownership to the caller.
type Conn interface {
	Send(context.Context, []byte) error
	ReceiveOwnedBatch(context.Context) ([]*packetbuf.Buffer, error)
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
	// Authenticatable learns when the Link's handshake completed.
	Authenticatable interface{ Authenticated() }
	// Keepalive learns when an authenticated frame arrived.
	Keepalive interface{ Alive() }
	// BatchSender sends several frames in one call.
	BatchSender interface {
		SendBatch(context.Context, [][]byte) error
	}
	// FrameWriter sends whole frames laid out back to back in one buffer.
	FrameWriter interface {
		SendFrames(context.Context, []byte) error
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

// Package carrier carries bounded messages between peers over UDP, TCP,
// WebSocket and QUIC, without encryption or overlay routing. Every carrier
// preserves message boundaries.
package carrier

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"net/url"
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

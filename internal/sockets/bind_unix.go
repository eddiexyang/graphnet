//go:build unix

package sockets

import (
	"net/netip"
	"syscall"
)

const canBindEarly = true

// bindEarly binds the socket c to address, or to the unspecified address
// for none, on a port the host picks, and returns that port.
func bindEarly(c syscall.RawConn, ipv6 bool, address netip.Addr) (port uint16, err error) {
	sa := sockaddr(ipv6, address)
	if cerr := c.Control(func(fd uintptr) {
		if err = syscall.Bind(int(fd), sa); err != nil {
			return
		}
		var bound syscall.Sockaddr
		if bound, err = syscall.Getsockname(int(fd)); err == nil {
			port = sockaddrPort(bound)
		}
	}); cerr != nil {
		return 0, cerr
	}
	return port, err
}

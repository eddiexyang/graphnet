//go:build unix || windows

package sockets

import (
	"net/netip"
	"syscall"
)

// sockaddr is address, or the unspecified address for none, on port 0, for
// a socket of IPv6 or IPv4.
func sockaddr(ipv6 bool, address netip.Addr) syscall.Sockaddr {
	if ipv6 {
		sa := &syscall.SockaddrInet6{}
		if address.IsValid() {
			sa.Addr = address.As16()
		}
		return sa
	}
	sa := &syscall.SockaddrInet4{}
	if address.IsValid() {
		sa.Addr = address.Unmap().As4()
	}
	return sa
}

func sockaddrPort(sa syscall.Sockaddr) uint16 {
	switch a := sa.(type) {
	case *syscall.SockaddrInet4:
		return uint16(a.Port)
	case *syscall.SockaddrInet6:
		return uint16(a.Port)
	}
	return 0
}

//go:build !unix && !windows

package sockets

import (
	"errors"
	"net/netip"
	"syscall"
)

// canBindEarly is false: a socket is added once it connected.
const canBindEarly = false

func bindEarly(syscall.RawConn, bool, netip.Addr) (uint16, error) {
	return 0, errors.ErrUnsupported
}

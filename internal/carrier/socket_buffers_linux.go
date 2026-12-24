//go:build linux

package carrier

import (
	"os"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// LinkBuffers gives a Link's socket the host's socket buffer limits,
// net.core.rmem_max and wmem_max. The kernel doubles what a socket asks for,
// so it asks for half of each. A socket whose buffers are set keeps them: the
// kernel no longer tunes them. Without the limits the socket is left as it is.
// It runs before bind or connect, so a connection's window scale fits them.
func LinkBuffers(_, _ string, c syscall.RawConn) error {
	receive, send := linkBufferRequests()
	var err error
	if outer := c.Control(func(fd uintptr) {
		if receive > 0 {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, receive)
		}
		if err == nil && send > 0 {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF, send)
		}
	}); outer != nil {
		return outer
	}
	return err
}

// linkBufferRequests returns the sizes a Link socket asks for: half of
// net.core.rmem_max and wmem_max, or zero for one that cannot be read.
func linkBufferRequests() (receive, send int) {
	return coreLimit("rmem_max") / 2, coreLimit("wmem_max") / 2
}

func coreLimit(name string) int {
	raw, err := os.ReadFile("/proc/sys/net/core/" + name)
	if err != nil {
		return 0
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || limit < 0 {
		return 0
	}
	return limit
}

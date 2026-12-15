//go:build linux

package agent

import (
	"net"

	"golang.org/x/sys/unix"
)

func setTestUDPReadBuffer(uc *net.UDPConn, size int) {
	_ = uc.SetReadBuffer(size)
	if raw, err := uc.SyscallConn(); err == nil {
		_ = raw.Control(func(fd uintptr) {
			_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, size)
		})
	}
}

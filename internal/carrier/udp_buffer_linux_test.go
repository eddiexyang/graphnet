//go:build linux

package carrier

import (
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestUDPSendBuffer(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()

	_ = newUDPBatchSocket(socket)

	raw, err := socket.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var actual int
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		actual, optionErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_SNDBUF)
	}); err != nil || optionErr != nil {
		t.Fatalf("getsockopt SO_SNDBUF: err=%v/%v", err, optionErr)
	}

	want := udpSendBuffer
	if unix.Geteuid() != 0 {
		if data, err := os.ReadFile("/proc/sys/net/core/wmem_max"); err == nil {
			if capBytes, err := strconv.Atoi(strings.TrimSpace(string(data))); err == nil && capBytes > 0 && capBytes < want {
				want = capBytes
			}
		}
	}
	// Linux doubles the requested SO_SNDBUF value for kernel accounting overhead.
	if actual < 2*want {
		t.Fatalf("SO_SNDBUF=%d, want >= %d (requested=%d euid=%d)", actual, 2*want, want, unix.Geteuid())
	}
}

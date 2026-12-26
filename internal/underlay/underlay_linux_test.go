package underlay

import (
	"context"
	"os"
	"strings"
	"syscall"
	"testing"

	"github.com/eddiexyang/graphnet/internal/sockets"
	"golang.org/x/sys/unix"
)

// With --fwmark every socket opened through the hooks carries the mark.
func TestFWMarkOnEverySocket(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("setting a socket mark needs CAP_NET_ADMIN")
	}
	policy, err := New(Options{FWMark: 0xca6c}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := sockets.With(context.Background(), sockets.Hooks{Control: policy.Control()})
	mark := func(c syscall.Conn) int {
		raw, err := c.SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var value int
		var get error
		raw.Control(func(fd uintptr) { value, get = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK) })
		if get != nil {
			t.Fatal(get)
		}
		return value
	}
	listener, err := sockets.Listen(ctx, nil, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan syscall.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			accepted <- c.(syscall.Conn)
		}
	}()
	conn, err := sockets.Dial(ctx, sockets.Dialer{}, "tcp4", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	packet, err := sockets.ListenPacket(ctx, nil, "udp6", "[::1]:0")
	if err != nil && !strings.Contains(err.Error(), "address") {
		t.Fatal(err)
	}
	server := <-accepted
	for name, c := range map[string]syscall.Conn{"listener": listener.(syscall.Conn), "dialed": conn.(syscall.Conn), "accepted": server} {
		if got := mark(c); got != 0xca6c {
			t.Errorf("%s socket mark %#x", name, got)
		}
	}
	if packet != nil {
		if got := mark(packet.(syscall.Conn)); got != 0xca6c {
			t.Errorf("UDP socket mark %#x", got)
		}
		packet.Close()
	}
	if p, err := New(Options{}, nil, nil); err != nil || p.Control() != nil {
		t.Fatalf("no option: %v, control %v", err, p.Control() != nil)
	}
	if _, err := New(Options{BindInterface: Auto}, nil, nil); err == nil {
		t.Fatal("--bind-interface accepted on Linux")
	}
}

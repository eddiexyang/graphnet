//go:build linux

package carrier

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/testutil"
)

// The Links' UDP socket has the host's socket buffer limits. With 16 MiB
// limits that exceeds what it had before, 14 MiB to receive and 2 MiB to
// send, so the tests below tell the two apart.
const udpTestCore = 16 << 20

// udpTestLimits sets the host's socket buffer limits to udpTestCore for the
// test. A test run again in a network namespace, which cannot set them, finds
// them set by the run that started it.
func udpTestLimits(t *testing.T) {
	t.Helper()
	if os.Getenv("GRAPHNET_NETNS_TEST") != t.Name() {
		testutil.CoreSocketLimits(t, udpTestCore)
	}
	for _, name := range []string{"rmem_max", "wmem_max"} {
		if limit := coreLimit(name); limit != udpTestCore {
			t.Fatalf("net.core.%s = %d, want %d", name, limit, udpTestCore)
		}
	}
}

// A burst that the host's receive buffer limit holds arrives whole while
// nothing reads the Links' socket.
func TestUDPLinkSocketHoldsCoreSizedBurst(t *testing.T) {
	udpTestLimits(t)
	payload := make([]byte, 1400)
	sender, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer sender.Close()

	// What one datagram of the burst costs the receive buffer.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	if _, err := sender.WriteToUDP(payload, probe.LocalAddr().(*net.UDPAddr)); err != nil {
		t.Fatal(err)
	}
	truesize := waitQueue(t, probe, "rx")

	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = newUDPBatchSocket(socket)
	burst := udpTestCore * 95 / 100 / truesize
	for range burst {
		if _, err := sender.WriteToUDP(payload, socket.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}
	received := 0
	buf := make([]byte, 2048)
	for {
		socket.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		if _, _, err := socket.ReadFromUDP(buf); err != nil {
			break
		}
		received++
	}
	if received != burst {
		t.Fatalf("received %d of a burst of %d datagrams of %d bytes in the buffer each (%d bytes), want all", received, burst, truesize, burst*truesize)
	}
}

// The Links' socket takes datagrams until they fill the host's send buffer
// limit before a write waits for the path.
func TestUDPLinkSocketQueuesCoreSizedBurst(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace and a qdisc")
	}
	udpTestLimits(t)
	if !inUDPTestNamespace(t) {
		return
	}
	// lo releases next to nothing, and holds what it was given: unlike
	// netem, tbf leaves the datagrams charged to the socket that sent them.
	if out, err := exec.Command("ip", "link", "set", "lo", "up").CombinedOutput(); err != nil {
		t.Fatalf("lo up: %v %s", err, out)
	}
	if out, err := exec.Command("tc", "qdisc", "add", "dev", "lo", "root", "tbf", "rate", "8kbit", "burst", "1600", "limit", strconv.Itoa(4*udpTestCore)).CombinedOutput(); err != nil {
		t.Fatalf("tbf on lo: %v %s", err, out)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	_ = newUDPBatchSocket(socket)
	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	payload := make([]byte, 1400)
	for {
		socket.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
		if _, err := socket.WriteToUDP(payload, target); err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal(err)
			}
			break
		}
	}
	queued := waitQueue(t, socket, "tx")
	if queued < udpTestCore*9/10 {
		t.Fatalf("the socket took %d bytes before a write waited, want at least %d", queued, udpTestCore*9/10)
	}
}

// waitQueue returns the socket's transmit or receive queue, in bytes of
// buffer, from /proc/net/udp once it is not empty.
func waitQueue(t *testing.T, socket *net.UDPConn, which string) int {
	t.Helper()
	port := socket.LocalAddr().(*net.UDPAddr).Port
	local := fmt.Sprintf("0100007F:%04X", port)
	deadline := time.Now().Add(2 * time.Second)
	for {
		raw, err := os.ReadFile("/proc/net/udp")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(raw), "\n")[1:] {
			fields := strings.Fields(line)
			if len(fields) < 5 || fields[1] != local {
				continue
			}
			queues := strings.SplitN(fields[4], ":", 2)
			field := queues[1]
			if which == "tx" {
				field = queues[0]
			}
			n, err := strconv.ParseInt(field, 16, 64)
			if err != nil {
				t.Fatal(err)
			}
			if n > 0 {
				return int(n)
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("socket %s has nothing in its %s queue", local, which)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// inUDPTestNamespace runs the test again in a network namespace of its own,
// and reports whether this is that run.
func inUDPTestNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv("GRAPHNET_NETNS_TEST") == t.Name() {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "GRAPHNET_NETNS_TEST="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("in a network namespace: %v\n%s", err, out)
	}
	t.Logf("in a network namespace:\n%s", out)
	return false
}

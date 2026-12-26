//go:build linux

package agent

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// The path the Links cross: the host's socket buffer limits are 16 MiB, and
// at an 86 ms round trip a TCP connection with 16 MiB buffers carries 1
// Gbit/s, which its send buffer bounds (measured on Linux 6.12: 7560 segments
// of 1448 bytes in flight, 990 Mbit/s). Connections the kernel tunes are held
// to linkTestTuned, a quarter of it.
const (
	linkTestCore    = 16 << 20
	linkTestDelay   = 43 * time.Millisecond // each way: an 86 ms round trip
	linkTestTuned   = 4 << 20
	linkTestInitial = 16 << 10
	linkTestWarm    = 4 * time.Second
	linkTestMeasure = 6 * time.Second
	// linkTestRate is what the Link carries at least: 1 Gbit/s less the
	// Links' framing and measurement noise. Kernel tuning bounded by
	// linkTestTuned carries a quarter of 1 Gbit/s at most.
	linkTestRate = 850e6 / 8
	snatConns    = 32
)

// linkTestFloor is what a measurement must carry at least, in bytes per
// second: linkTestRate, and in a race detector build, 80% of the least that
// build carried over 18 runs of this test on 24 and on 2 cores (Mbit/s):
//
//	one connection, download  372-680, median 638 -> 295
//	one connection, upload    69-323, median 285  -> 55
//	SNAT, download            556-790, median 667 -> 440
//	SNAT, upload              79-985, median 714  -> 60
//
// The race build's Agent reads so slowly that the receiving socket's queue
// overflows its buffer: the kernel drops there (skmem d5 at 95 Mbit/s), and
// the sender's cubic window, cut at an 86 ms round trip, collapses an upload
// to under 100 Mbit/s in 3 of the 36 uploads (69, 79, 95).
func linkTestFloor(snat bool, mode byte) float64 {
	if !raceEnabled {
		return linkTestRate
	}
	mbits := map[[2]bool]float64{
		{false, false}: 295, {false, true}: 55,
		{true, false}: 440, {true, true}: 60,
	}[[2]bool{snat, mode == 'u'}]
	return mbits * 1e6 / 8
}

var skmem = regexp.MustCompile(`skmem:\(r\d+,rb(\d+),t\d+,tb(\d+)`)

// Links ask for the host's socket buffer limits and fill a path whose
// bandwidth-delay product needs them, in both directions, while the Agent's
// SNAT connections keep the kernel's tuning: 32 of them fill the same Links,
// each with buffers the kernel grew within its tuning bounds.
func TestLinkFillsBDPAndSNATAutotunes(t *testing.T) {
	if testing.Short() {
		t.Skip("fills a 1 Gbit/s, 86 ms path for half a minute")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace, netem and SNAT rules")
	}
	// The limits are the host's; the run in a network namespace, which
	// cannot set them, finds them set by the run that started it.
	if os.Getenv("GRAPHNET_NETNS_TEST") != t.Name() {
		testutil.CoreSocketLimits(t, linkTestCore)
	}
	for _, name := range []string{"rmem_max", "wmem_max"} {
		if limit := readCoreLimit(t, name); limit != linkTestCore {
			t.Fatalf("net.core.%s = %d, want %d", name, limit, linkTestCore)
		}
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Fatal("a SNAT gateway's rules need nft")
	}
	if _, err := exec.LookPath("ss"); err != nil {
		t.Fatal("reading the SNAT sockets' buffers needs ss")
	}
	if !inNetNamespace(t) {
		return
	}
	for name, value := range map[string]string{
		"tcp_rmem": fmt.Sprintf("4096 %d %d", linkTestInitial, linkTestTuned),
		"tcp_wmem": fmt.Sprintf("4096 %d %d", linkTestInitial, linkTestTuned),
		// A namespace takes the host's congestion control; BBR's periodic
		// probe of the round trip would cut the window during a measurement.
		"tcp_congestion_control": "cubic",
	} {
		if err := os.WriteFile("/proc/sys/net/ipv4/"+name, []byte(value), 0); err != nil {
			t.Fatal(err)
		}
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetMTU(lo, 1500); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	// Every Link crosses lo: each segment and each acknowledgement waits
	// linkTestDelay.
	delay(t, lo, linkTestDelay)
	listener := outsideService(t, 10*time.Millisecond)
	defer listener.Close()

	_, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Networks[0].Nodes[1].AdvertisedSubnets = []model.AdvertisedSubnet{
			{Prefix: netip.MustParsePrefix("0.0.0.0/0"), GatewayMode: model.GatewaySNAT},
		}
		// Direct Links only: Links sharing a hole-punched connection split
		// its buffers between them, so one of them carries about 770
		// Mbit/s here; see link.newStreamCredit.
		s.Networks[0].Edges[0].Methods = model.ConnectionMethods{IPv4Direct: true}
	})

	// One connection between the two nodes, each way: one Link's TCP carries it.
	address := tcpip.AddrFrom4(state.Networks[0].Nodes[1].Address.As4())
	overlay, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: address, Port: 5201}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer overlay.Close()
	go serveRate(overlay)
	for _, mode := range []byte{'d', 'u'} {
		var links string
		rate := measureRate(t, 1, mode, func(ctx context.Context) (net.Conn, error) {
			return devices[0].dialTCP(ctx, address, 5201, ipv4.ProtocolNumber)
		}, func() { links = linkSockets(t) })
		t.Logf("one overlay connection, %s: %.0f Mbit/s", direction(mode), rate*8/1e6)
		if floor := linkTestFloor(false, mode); rate < floor {
			t.Errorf("one overlay connection, %s: %.0f Mbit/s, want at least %.0f; the Links' TCP:\n%s", direction(mode), rate*8/1e6, floor*8/1e6, links)
		}
	}

	// 32 SNAT connections through the same Link to a service outside.
	go serveRate(listener)
	outside := tcpip.AddrFrom4([4]byte{203, 0, 113, 10})
	for _, mode := range []byte{'d', 'u'} {
		var buffers []snatBuffers
		var links string
		rate := measureRate(t, snatConns, mode, func(ctx context.Context) (net.Conn, error) {
			return devices[0].dialTCP(ctx, outside, 443, ipv4.ProtocolNumber)
		}, func() { buffers, links = snatSocketBuffers(t), linkSockets(t) })
		t.Logf("%d SNAT connections, %s: %.0f Mbit/s", snatConns, direction(mode), rate*8/1e6)
		if floor := linkTestFloor(true, mode); rate < floor {
			t.Errorf("%d SNAT connections, %s: %.0f Mbit/s, want at least %.0f; the Links' TCP:\n%s", snatConns, direction(mode), rate*8/1e6, floor*8/1e6, links)
		}
		if len(buffers) != snatConns {
			t.Fatalf("found %d SNAT sockets, want %d", len(buffers), snatConns)
		}
		for _, b := range buffers {
			// The direction's own buffer: what the SNAT socket receives
			// downloading, what it sends uploading.
			size := b.receive
			if mode == 'u' {
				size = b.send
			}
			if size <= linkTestInitial || size > linkTestTuned {
				t.Errorf("SNAT socket %s %s buffer %d, want the kernel's tuning: grown past %d, at most %d", b.local, direction(mode), size, linkTestInitial, linkTestTuned)
			}
		}
	}
}

func direction(mode byte) string {
	if mode == 'd' {
		return "download"
	}
	return "upload"
}

func readCoreLimit(t *testing.T, name string) int {
	t.Helper()
	raw, err := os.ReadFile("/proc/sys/net/core/" + name)
	if err != nil {
		t.Fatal(err)
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return limit
}

// delay makes every packet leaving link wait d.
func delay(t *testing.T, link netlink.Link, d time.Duration) {
	t.Helper()
	qdisc := netlink.NewNetem(netlink.QdiscAttrs{LinkIndex: link.Attrs().Index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT},
		netlink.NetemQdiscAttrs{Latency: uint32(d.Microseconds()), Limit: 1 << 20})
	if err := netlink.QdiscAdd(qdisc); err != nil {
		t.Fatalf("netem on %s: %v", link.Attrs().Name, err)
	}
}

// outsideService starts a host behind wan0, the default route, with a
// service at 203.0.113.10:443, and makes each way of the path wait d.
func outsideService(t *testing.T, d time.Duration) net.Listener {
	t.Helper()
	runtime.LockOSThread()
	hostNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer hostNS.Close()
	outside, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { outside.Close() })
	if err := netns.Set(hostNS); err != nil {
		t.Fatal(err)
	}
	runtime.UnlockOSThread()
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "wan0"}, PeerName: "pwan0"}); err != nil {
		t.Fatal(err)
	}
	peer, err := netlink.LinkByName("pwan0")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetNsFd(peer, int(outside)); err != nil {
		t.Fatal(err)
	}
	wan, err := netlink.LinkByName("wan0")
	if err != nil {
		t.Fatal(err)
	}
	wanAddr, _ := netlink.ParseAddr("198.51.100.1/30")
	if err := netlink.AddrAdd(wan, wanAddr); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(wan); err != nil {
		t.Fatal(err)
	}
	delay(t, wan, d)
	listening := make(chan net.Listener, 1)
	failed := make(chan error, 1)
	go func() {
		// The thread stays in the outside namespace and ends with the
		// goroutine; the listener keeps its namespace on any thread.
		runtime.LockOSThread()
		var ln net.Listener
		err := func() error {
			if err := netns.Set(outside); err != nil {
				return err
			}
			pwan, err := netlink.LinkByName("pwan0")
			if err != nil {
				return err
			}
			address, _ := netlink.ParseAddr("198.51.100.2/30")
			if err := netlink.AddrAdd(pwan, address); err != nil {
				return err
			}
			if err := netlink.LinkSetUp(pwan); err != nil {
				return err
			}
			qdisc := netlink.NewNetem(netlink.QdiscAttrs{LinkIndex: pwan.Attrs().Index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT},
				netlink.NetemQdiscAttrs{Latency: uint32(d.Microseconds()), Limit: 1 << 20})
			if err := netlink.QdiscAdd(qdisc); err != nil {
				return err
			}
			outsideLo, err := netlink.LinkByName("lo")
			if err != nil {
				return err
			}
			service, _ := netlink.ParseAddr("203.0.113.10/32")
			if err := netlink.LinkSetUp(outsideLo); err != nil {
				return err
			}
			if err := netlink.AddrAdd(outsideLo, service); err != nil {
				return err
			}
			ln, err = net.Listen("tcp4", "203.0.113.10:443")
			return err
		}()
		failed <- err
		listening <- ln
	}()
	if err := <-failed; err != nil {
		t.Fatalf("outside service: %v", err)
	}
	listener := <-listening
	_, everywhere, _ := net.ParseCIDR("0.0.0.0/0")
	if err := netlink.RouteAdd(&netlink.Route{Dst: everywhere, Gw: net.ParseIP("198.51.100.2"), LinkIndex: wan.Attrs().Index}); err != nil {
		t.Fatal(err)
	}
	return listener
}

// serveRate serves each connection by its first byte: 'd' sends until the
// connection ends, 'u' reads until it ends.
func serveRate(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() {
			defer conn.Close()
			mode := make([]byte, 1)
			if _, err := io.ReadFull(conn, mode); err != nil {
				return
			}
			if mode[0] == 'd' {
				buf := make([]byte, 256<<10)
				for {
					if _, err := conn.Write(buf); err != nil {
						return
					}
				}
			}
			io.Copy(io.Discard, conn)
		}()
	}
}

// measureRate runs conns connections in mode 'd' or 'u' for linkTestWarm
// plus linkTestMeasure and returns the bytes per second they carried
// together after the warm-up: what the dialer read downloading, what it wrote
// uploading, which differs from what arrived by no more than its stack's send
// buffer. during runs in the middle of the measurement.
func measureRate(t *testing.T, conns int, mode byte, dial func(context.Context) (net.Conn, error), during func()) float64 {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var opened []net.Conn
	defer func() {
		for _, c := range opened {
			c.Close()
		}
	}()
	for range conns {
		c, err := dial(ctx)
		if err != nil {
			t.Fatal(err)
		}
		opened = append(opened, c)
		if _, err := c.Write([]byte{mode}); err != nil {
			t.Fatal(err)
		}
	}
	var counting atomic.Bool
	var counted atomic.Int64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range opened {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 256<<10)
			for {
				select {
				case <-stop:
					return
				default:
				}
				var n int
				var err error
				if mode == 'd' {
					n, err = c.Read(buf)
				} else {
					n, err = c.Write(buf)
				}
				if counting.Load() {
					counted.Add(int64(n))
				}
				if err != nil {
					return
				}
			}
		}()
	}
	time.Sleep(linkTestWarm)
	counting.Store(true)
	start := time.Now()
	time.Sleep(linkTestMeasure / 2)
	if during != nil {
		during()
	}
	time.Sleep(linkTestMeasure / 2)
	counting.Store(false)
	elapsed := time.Since(start)
	close(stop)
	for _, c := range opened {
		c.Close()
	}
	wg.Wait()
	opened = nil
	return float64(counted.Load()) / elapsed.Seconds()
}

type snatBuffers struct {
	local         string
	receive, send int
}

// snatSocketBuffers reads the buffers of the SNAT gateway's connections to
// the outside service: the host TCP sockets the Agent dialed.
func snatSocketBuffers(t *testing.T) []snatBuffers {
	t.Helper()
	out, err := exec.Command("ss", "-tmnH", "state", "established", "dst", "203.0.113.10:443").CombinedOutput()
	if err != nil {
		t.Fatalf("ss: %v %s", err, out)
	}
	var found []snatBuffers
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := 0; i < len(lines); i++ {
		fields := strings.Fields(lines[i])
		if len(fields) < 4 {
			continue
		}
		// ss prints the memory line after the socket's line.
		memory := lines[i]
		if !strings.Contains(memory, "skmem") && i+1 < len(lines) {
			memory = lines[i+1]
			i++
		}
		m := skmem.FindStringSubmatch(memory)
		if m == nil {
			continue
		}
		receive, _ := strconv.Atoi(m[1])
		send, _ := strconv.Atoi(m[2])
		found = append(found, snatBuffers{local: fields[2], receive: receive, send: send})
	}
	return found
}

// linkSockets describes the Links' TCP connections, which cross lo, for a
// failure report.
func linkSockets(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("ss", "-tmiHn", "state", "established", "src", "127.0.0.1").CombinedOutput()
	if err != nil {
		return fmt.Sprintf("ss: %v %s", err, out)
	}
	return string(out)
}

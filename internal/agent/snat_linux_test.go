//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/forwarding"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// inNetNamespace reports whether the test runs in a network namespace of its
// own. If not, it runs the test again in one and reports false.
func inNetNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv("GRAPHNET_NETNS_TEST") == t.Name() {
		return true
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "GRAPHNET_NETNS_TEST="+t.Name())
	attrs := &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	if os.Geteuid() != 0 {
		attrs.Cloneflags |= syscall.CLONE_NEWUSER
		attrs.UidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}}
		attrs.GidMappings = []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}}
	}
	cmd.SysProcAttr = attrs
	out, err := cmd.CombinedOutput()
	if err != nil {
		if os.Geteuid() != 0 && errors.Is(err, syscall.EPERM) {
			t.Skipf("network namespace unavailable without privileges: %v", err)
		}
		t.Fatalf("netns helper failed: %v\n%s", err, out)
	}
	t.Logf("in a network namespace:\n%s", out)
	return false
}

func TestDialSNATIsolatesHostAndOtherNetworkRoutes(t *testing.T) {
	if !inNetNamespace(t) {
		return
	}

	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}

	// Peer namespace hosts the external TCP server behind two WAN NICs (ECMP).
	runtime.LockOSThread()
	hostNS, err := netns.Get()
	if err != nil {
		t.Fatal(err)
	}
	defer hostNS.Close()
	peerNS, err := netns.New()
	if err != nil {
		t.Fatal(err)
	}
	defer peerNS.Close()
	if err := netns.Set(hostNS); err != nil {
		t.Fatal(err)
	}
	runtime.UnlockOSThread()

	setupWAN := func(hostName, peerName, hostCIDR, peerCIDR string) (int, net.IP) {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: hostName}, PeerName: peerName}
		if err := netlink.LinkAdd(veth); err != nil {
			t.Fatal(err)
		}
		peerLink, err := netlink.LinkByName(peerName)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetNsFd(peerLink, int(peerNS)); err != nil {
			t.Fatal(err)
		}
		hostLink, err := netlink.LinkByName(hostName)
		if err != nil {
			t.Fatal(err)
		}
		hAddr, err := netlink.ParseAddr(hostCIDR)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.AddrAdd(hostLink, hAddr); err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(hostLink); err != nil {
			t.Fatal(err)
		}
		pAddr, err := netlink.ParseAddr(peerCIDR)
		if err != nil {
			t.Fatal(err)
		}
		runtime.LockOSThread()
		if err := netns.Set(peerNS); err != nil {
			runtime.UnlockOSThread()
			t.Fatal(err)
		}
		pLink, err := netlink.LinkByName(peerName)
		if err == nil {
			err = netlink.AddrAdd(pLink, pAddr)
		}
		if err == nil {
			err = netlink.LinkSetUp(pLink)
		}
		_ = netns.Set(hostNS)
		runtime.UnlockOSThread()
		if err != nil {
			t.Fatal(err)
		}
		return hostLink.Attrs().Index, pAddr.IP
	}

	wan0Idx, wan0GW := setupWAN("wan0", "pwan0", "198.51.100.1/30", "198.51.100.2/30")
	wan1Idx, wan1GW := setupWAN("wan1", "pwan1", "198.51.100.5/30", "198.51.100.6/30")

	// Start an external TCP target on 203.0.113.10:8080 inside peerNS.
	listenerReady := make(chan error, 1)
	serverDone := make(chan error, 1)
	go func() {
		// Stay locked to this OS thread without unlocking so the Go runtime
		// terminates the peerNS thread on exit instead of returning it to the pool.
		runtime.LockOSThread()
		if err := netns.Set(peerNS); err != nil {
			listenerReady <- err
			return
		}
		loPeer, err := netlink.LinkByName("lo")
		if err == nil {
			err = netlink.LinkSetUp(loPeer)
		}
		if err == nil {
			addr, _ := netlink.ParseAddr("203.0.113.10/32")
			err = netlink.AddrAdd(loPeer, addr)
		}
		if err != nil {
			listenerReady <- err
			return
		}
		ln, err := net.Listen("tcp4", "203.0.113.10:8080")
		if err != nil {
			listenerReady <- err
			return
		}
		defer ln.Close()
		listenerReady <- nil
		conn, err := ln.Accept()
		if err != nil {
			serverDone <- err
			return
		}
		defer conn.Close()
		_, err = conn.Write([]byte("external-ok"))
		serverDone <- err
	}()
	if err := <-listenerReady; err != nil {
		t.Fatal(err)
	}

	// Install a dual-NIC ECMP default route via wan0 and wan1.
	_, defaultDst, _ := net.ParseCIDR("0.0.0.0/0")
	if err := netlink.RouteAdd(&netlink.Route{
		Dst: defaultDst,
		MultiPath: []*netlink.NexthopInfo{
			{LinkIndex: wan0Idx, Gw: wan0GW, Hops: 1},
			{LinkIndex: wan1Idx, Gw: wan1GW, Hops: 1},
		},
	}); err != nil {
		t.Fatal(err)
	}

	// Open two GraphNet TUNs on this host: Network A (6.6.6.2/24) and Network B (7.7.7.2/24).
	tunA, err := tunnel.Open(tunnel.Config{Name: "gntesta", Address: netip.MustParsePrefix("6.6.6.2/24"), MTU: 1280})
	if err != nil {
		if errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EPERM) {
			t.Skipf("/dev/net/tun unavailable: %v", err)
		}
		t.Fatal(err)
	}
	defer tunA.Close()
	tunB, err := tunnel.Open(tunnel.Config{Name: "gntestb", Address: netip.MustParsePrefix("7.7.7.2/24"), MTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	defer tunB.Close()

	// Also add a custom static route pointing into Network B's TUN.
	linkB, err := netlink.LinkByName(tunB.Name())
	if err != nil {
		t.Fatal(err)
	}
	_, customNetB, _ := net.ParseCIDR("10.99.0.0/24")
	if err := netlink.RouteAdd(&netlink.Route{Dst: customNetB, LinkIndex: linkB.Attrs().Index}); err != nil {
		t.Fatal(err)
	}

	netAID := model.ID("00000000000000000000000000000001")
	netBID := model.ID("00000000000000000000000000000002")
	// Bind an extra unicast IP on lo (e.g. Anycast/BGP loopback /32).
	loExtraAddr, _ := netlink.ParseAddr("1.2.3.4/32")
	if err := netlink.AddrAdd(lo, loExtraAddr); err != nil {
		t.Fatal(err)
	}

	// Start local TCP listeners on WAN IP (198.51.100.1:8081), lo extra IP (1.2.3.4:8082),
	// and Network B self IP (7.7.7.2:8083).
	startEcho := func(addr, msg string) {
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte(msg))
				_ = c.Close()
			}
		}()
	}
	startEcho("198.51.100.1:8081", "wan-self-ok")
	startEcho("1.2.3.4:8082", "lo-vip-ok")
	startEcho("7.7.7.2:8083", "netb-self-ok")

	state := &runtimeState{
		snapshot: model.Snapshot{
			Networks: []model.NetworkConfig{
				{
					ID:   netAID,
					CIDR: netip.MustParsePrefix("6.6.6.0/24"),
					Self: model.Node{
						AdvertisedSubnets: []model.AdvertisedSubnet{
							{Prefix: netip.MustParsePrefix("0.0.0.0/0"), GatewayMode: model.GatewaySNAT},
						},
					},
				},
				{ID: netBID, CIDR: netip.MustParsePrefix("7.7.7.0/24")},
			},
		},
		devices: map[model.ID]*runtimeTunnel{
			netAID: newRuntimeTunnel(tunA),
			netBID: newRuntimeTunnel(tunB),
		},
		selfAddress: map[model.ID]netip.Addr{
			netAID: netip.MustParseAddr("6.6.6.2"),
			netBID: netip.MustParseAddr("7.7.7.2"),
		},
	}

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dp := &DataPlane{identity: priv}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	blocked := []struct {
		name string
		dst  string
	}{
		{"other network peer via 0/0", "7.7.7.1:8080"},
		{"other network self via 0/0", "7.7.7.2:8083"},
		{"same network peer", "6.6.6.11:8080"},
		{"same network self", "6.6.6.2:8080"},
		{"static route via other TUN", "10.99.0.5:8080"},
		{"lo extra unicast via 0/0", "1.2.3.4:8082"},
		{"loopback", "127.0.0.1:8080"},
	}
	for _, tc := range blocked {
		conn, err := dp.dialSNAT(ctx, state, netAID, netip.MustParseAddrPort(tc.dst))
		if conn != nil {
			conn.Close()
		}
		if !errors.Is(err, forwarding.ErrDestination) {
			t.Fatalf("%s (%s): got err=%v, want ErrDestination", tc.name, tc.dst, err)
		}
	}

	// Host WAN local address (on wan0, not lo) must be allowed even via 0.0.0.0/0 SNAT.
	wanConn, err := dp.dialSNAT(ctx, state, netAID, netip.MustParseAddrPort("198.51.100.1:8081"))
	if err != nil {
		t.Fatalf("host WAN local dialSNAT failed: %v", err)
	}
	wanGot, err := io.ReadAll(wanConn)
	wanConn.Close()
	if err != nil || string(wanGot) != "wan-self-ok" {
		t.Fatalf("host WAN local read=%q, err=%v", wanGot, err)
	}

	// External destination over dual-NIC ECMP default route must succeed.
	conn, err := dp.dialSNAT(ctx, state, netAID, netip.MustParseAddrPort("203.0.113.10:8080"))
	if err != nil {
		t.Fatalf("external ECMP dialSNAT failed: %v", err)
	}
	defer conn.Close()
	got, err := io.ReadAll(conn)
	if err != nil || string(got) != "external-ok" {
		t.Fatalf("external ECMP read=%q, err=%v", got, err)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}

	// Now explicitly advertise lo VIP (1.2.3.4/32) and Network B (7.7.7.0/24) in Network A.
	state.snapshot.Networks[0].Self.AdvertisedSubnets = append(
		state.snapshot.Networks[0].Self.AdvertisedSubnets,
		model.AdvertisedSubnet{Prefix: netip.MustParsePrefix("1.2.3.4/32"), GatewayMode: model.GatewaySNAT},
		model.AdvertisedSubnet{Prefix: netip.MustParsePrefix("7.7.7.0/24"), GatewayMode: model.GatewaySNAT},
	)

	loConn, err := dp.dialSNAT(ctx, state, netAID, netip.MustParseAddrPort("1.2.3.4:8082"))
	if err != nil {
		t.Fatalf("explicitly advertised lo VIP dialSNAT failed: %v", err)
	}
	loGot, err := io.ReadAll(loConn)
	loConn.Close()
	if err != nil || string(loGot) != "lo-vip-ok" {
		t.Fatalf("explicitly advertised lo VIP read=%q, err=%v", loGot, err)
	}

	netBConn, err := dp.dialSNAT(ctx, state, netAID, netip.MustParseAddrPort("7.7.7.2:8083"))
	if err != nil {
		t.Fatalf("explicitly advertised other network self dialSNAT failed: %v", err)
	}
	netBGot, err := io.ReadAll(netBConn)
	netBConn.Close()
	if err != nil || string(netBGot) != "netb-self-ok" {
		t.Fatalf("explicitly advertised other network self read=%q, err=%v", netBGot, err)
	}

	if err := checkSNATRoute(state, netAID, netip.MustParseAddr("7.7.7.1")); err != nil {
		t.Fatalf("explicitly advertised other network peer checkSNATRoute failed: %v", err)
	}
	// Unadvertised 10.99.0.5 via tunB and standard 127.0.0.1 must remain blocked.
	for _, dst := range []string{"10.99.0.5", "127.0.0.1", "6.6.6.11"} {
		if err := checkSNATRoute(state, netAID, netip.MustParseAddr(dst)); !errors.Is(err, forwarding.ErrDestination) {
			t.Fatalf("checkSNATRoute(%s) = %v, want ErrDestination", dst, err)
		}
	}
}

// A TCP connection to an address outside the network leaves a SNAT gateway
// as a connection of the host's own TCP: through the host's route, from its
// address on the way out, and under the gateway rules the Agent installs.
func TestTCPSNATEgressThroughTheHost(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("a SNAT gateway's rules need root")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Skip("a SNAT gateway's rules need nft")
	}
	if !inNetNamespace(t) {
		return
	}
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	// The outside world: a host behind the WAN link, with a service at
	// 203.0.113.10:443.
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
	defer outside.Close()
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
	listening := make(chan net.Listener, 1)
	go func() {
		// The thread stays in the outside namespace and ends with the
		// goroutine; the listener keeps its namespace on any thread.
		runtime.LockOSThread()
		var ln net.Listener
		defer func() { listening <- ln }()
		if netns.Set(outside) != nil {
			return
		}
		pwan, err := netlink.LinkByName("pwan0")
		if err != nil {
			return
		}
		address, _ := netlink.ParseAddr("198.51.100.2/30")
		if netlink.AddrAdd(pwan, address) != nil || netlink.LinkSetUp(pwan) != nil {
			return
		}
		outsideLo, err := netlink.LinkByName("lo")
		if err != nil {
			return
		}
		service, _ := netlink.ParseAddr("203.0.113.10/32")
		if netlink.LinkSetUp(outsideLo) != nil || netlink.AddrAdd(outsideLo, service) != nil {
			return
		}
		ln, _ = net.Listen("tcp4", "203.0.113.10:443")
	}()
	listener := <-listening
	if listener == nil {
		t.Fatal("the outside service did not start")
	}
	defer listener.Close()
	_, everywhere, _ := net.ParseCIDR("0.0.0.0/0")
	if err := netlink.RouteAdd(&netlink.Route{Dst: everywhere, Gw: net.ParseIP("198.51.100.2"), LinkIndex: wan.Attrs().Index}); err != nil {
		t.Fatal(err)
	}

	_, devices, state := streamAgents(t, model.TCP, func(s *model.State) {
		s.Networks[0].Nodes[2].AdvertisedSubnets = []model.AdvertisedSubnet{
			{Prefix: netip.MustParsePrefix("0.0.0.0/0"), GatewayMode: model.GatewaySNAT},
			{Prefix: netip.MustParsePrefix("198.51.100.128/25"), GatewayMode: model.GatewayRoute},
		}
	})
	if out, err := exec.Command("nft", "list", "tables").CombinedOutput(); err != nil || !bytes.Contains(out, []byte("graphnet_")) {
		t.Fatalf("the gateway installed no rules: %s %v", out, err)
	}

	payload := bytes.Repeat([]byte("SNAT egress kernel TCP stream\n"), 8*1024)
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		if from := conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr(); from != netip.MustParseAddr("198.51.100.1") {
			serverErr <- fmt.Errorf("the service saw %s, not the gateway's WAN address", from)
			return
		}
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		raw, err := io.ReadAll(conn)
		if err == nil && !bytes.Equal(raw, payload) {
			err = errors.New("SNAT stream payload changed")
		}
		if err == nil {
			_, err = conn.Write([]byte("snat ok"))
		}
		if err == nil {
			err = conn.(*net.TCPConn).CloseWrite()
		}
		serverErr <- err
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4([4]byte{203, 0, 113, 10}), 443, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "snat ok" {
		t.Fatalf("SNAT reply %q, %v", reply, err)
	}
	if err := <-serverErr; err != nil {
		t.Fatal(err)
	}
	if devices[2].writes.Load() != 0 {
		t.Fatalf("SNAT egress wrote %d packets to egress TUN", devices[2].writes.Load())
	}
	// A more-specific non-SNAT prefix and overlay addresses still use the
	// egress node's TUN/stack rather than host SNAT dialing.
	routed := netip.MustParseAddr("198.51.100.200")
	if err := devices[2].stack.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(routed.As4()), PrefixLen: 32}}, stack.AddressProperties{}); err != nil {
		t.Fatal(err)
	}
	transferApplication(t, devices[0], devices[2], routed)
	transferApplication(t, devices[0], devices[2], state.Networks[0].Nodes[2].Address)
}

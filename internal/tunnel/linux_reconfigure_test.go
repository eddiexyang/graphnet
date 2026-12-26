//go:build linux

package tunnel

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// inNamespace runs the calling test again in a new network namespace, where
// it may create TUN interfaces; it returns true in that run.
func inNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv("GRAPHNET_NETNS_TEST") == t.Name() {
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace and TUN devices")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "GRAPHNET_NETNS_TEST="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("in a network namespace: %v\n%s", err, out)
	}
	t.Logf("in a network namespace:\n%s", out)
	return false
}

// addresses are the interface's addresses.
func addresses(t *testing.T, index int) []netip.Prefix {
	t.Helper()
	link, err := netlink.LinkByIndex(index)
	if err != nil {
		t.Fatal(err)
	}
	list, err := netlink.AddrList(link, unix.AF_UNSPEC)
	if err != nil {
		t.Fatal(err)
	}
	var out []netip.Prefix
	for _, a := range list {
		if ip, ok := netip.AddrFromSlice(a.IP); ok && !ip.Unmap().IsLinkLocalUnicast() {
			ones, _ := a.Mask.Size()
			out = append(out, netip.PrefixFrom(ip.Unmap(), ones))
		}
	}
	return out
}

// prefixRoutes are the kernel's routes through the interface for addresses
// on it.
func prefixRoutes(t *testing.T, index int) []string {
	t.Helper()
	routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{LinkIndex: index, Protocol: unix.RTPROT_KERNEL, Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_OIF|netlink.RT_FILTER_PROTOCOL|netlink.RT_FILTER_TABLE)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range routes {
		out = append(out, r.Dst.String())
	}
	return out
}

// A network's interface is gn and the last 13 hex digits of its ID.
func TestNetworkName(t *testing.T) {
	if got := NetworkName("0123456789abcdef0123456789abcdef"); got != "gn3456789abcdef" || len(got) != 15 {
		t.Fatalf("name %q", got)
	}
	if err := (Config{Name: NetworkName("0123456789abcdef0123456789abcdef"), Address: netip.MustParsePrefix("10.0.0.1/24"), MTU: 1400}).Validate(); err != nil {
		t.Fatal(err)
	}
}

// An address or MTU change takes effect on the same interface: its index,
// and so the routes through it, stay; the old address and its prefix route
// go, the new ones come. Within one subnet too, where taking off the old
// primary address may take the new one with it.
func TestLinuxTUNReconfiguresInPlace(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	name := NetworkName("0123456789abcdef0123456789abcdef")
	device, err := Open(Config{Name: name, Address: netip.MustParsePrefix("10.66.0.2/24"), MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	index := device.(*native).Index()
	link, err := netlink.LinkByName(name)
	if err != nil || link.Attrs().Index != index {
		t.Fatalf("interface %s: %v", name, err)
	}
	// The interface promotes secondary addresses, as a new interface takes
	// from net.ipv4.conf.default here; set explicitly.
	promote := func(v string) {
		t.Helper()
		if err := os.WriteFile("/proc/sys/net/ipv4/conf/"+name+"/promote_secondaries", []byte(v), 0); err != nil {
			t.Fatal(err)
		}
	}
	promote("1")
	// A route of ours through the interface, as an Agent installs for a
	// subnet behind a peer.
	_, subnet, _ := net.ParseCIDR("192.0.2.0/24")
	if err := netlink.RouteAdd(&netlink.Route{LinkIndex: index, Dst: subnet}); err != nil {
		t.Fatal(err)
	}
	reconfigurable := device.(Reconfigurable)
	for _, change := range []struct {
		name   string
		config Config
		apply  func() error
	}{
		{"address and prefix", Config{Address: netip.MustParsePrefix("10.77.0.9/16"), MTU: 1400}, nil},
		{"address in the same subnet", Config{Address: netip.MustParsePrefix("10.77.0.10/16"), MTU: 1400}, nil},
		{"MTU", Config{Address: netip.MustParsePrefix("10.77.0.10/16"), MTU: 1280}, func() error { return device.(MTUSetter).SetMTU(1280) }},
		{"address and MTU", Config{Address: netip.MustParsePrefix("10.88.1.1/24"), MTU: 1420}, nil},
	} {
		before := device.Configuration().Address
		apply := change.apply
		if apply == nil {
			apply = func() error { return reconfigurable.Reconfigure(change.config) }
		}
		if err := apply(); err != nil {
			t.Fatalf("%s: %v", change.name, err)
		}
		link, err := netlink.LinkByName(name)
		if err != nil || link.Attrs().Index != index {
			t.Fatalf("%s: the interface was replaced: %v", change.name, err)
		}
		if got := addresses(t, index); len(got) != 1 || got[0] != change.config.Address {
			t.Fatalf("%s: addresses %v, want %v only", change.name, got, change.config.Address)
		}
		if link.Attrs().MTU != change.config.MTU {
			t.Fatalf("%s: MTU %d, want %d", change.name, link.Attrs().MTU, change.config.MTU)
		}
		wantPrefix := change.config.Address.Masked().String()
		if got := prefixRoutes(t, index); len(got) != 1 || got[0] != wantPrefix {
			t.Fatalf("%s: prefix routes %v, want %s only (was %s)", change.name, got, wantPrefix, before.Masked())
		}
		if got := device.Configuration(); got.Address != change.config.Address || got.MTU != change.config.MTU || got.Name != name {
			t.Fatalf("%s: configuration %+v", change.name, got)
		}
		routes, err := netlink.RouteListFiltered(unix.AF_INET, &netlink.Route{Dst: subnet}, netlink.RT_FILTER_DST)
		if err != nil || len(routes) != 1 || routes[0].LinkIndex != index {
			t.Fatalf("%s: our route to %s: %+v %v", change.name, subnet, routes, err)
		}
	}
	// Without promotion, a change within the subnet leaves the interface
	// without an address and the kernel without the routes through it: the
	// device reports itself unavailable, to be replaced.
	promote("0")
	if err := reconfigurable.Reconfigure(Config{Address: netip.MustParsePrefix("10.88.1.2/24"), MTU: 1420}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a change that took the routes away: %v, want ErrUnavailable", err)
	}
	promote("1")
	if err := reconfigurable.Reconfigure(Config{Name: "gnelse", Address: netip.MustParsePrefix("10.88.1.1/24"), MTU: 1420}); err == nil {
		t.Fatal("renamed the interface")
	}
	device.Close()
	if err := reconfigurable.Reconfigure(Config{Address: netip.MustParsePrefix("10.99.0.1/24"), MTU: 1400}); err == nil {
		t.Fatal("reconfigured a closed device")
	}
}

// A device under a name another device holds does not open, and the first
// keeps its interface.
func TestLinuxTUNNameIsExclusive(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	name := NetworkName("ffffffffffffffffff3456789abcdef0")
	first, err := Open(Config{Name: name, Address: netip.MustParsePrefix("10.66.0.2/24"), MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	index := first.(*native).Index()
	second, err := Open(Config{Name: name, Address: netip.MustParsePrefix("10.67.0.2/24"), MTU: 1400})
	if err == nil {
		second.Close()
		t.Fatal("a second device opened under the first one's name")
	}
	t.Logf("second device: %v", err)
	link, err := netlink.LinkByName(name)
	if err != nil || link.Attrs().Index != index {
		t.Fatalf("the first device lost its interface: %v", err)
	}
	if got := addresses(t, index); len(got) != 1 || got[0] != netip.MustParsePrefix("10.66.0.2/24") {
		t.Fatalf("the first device's addresses %v", got)
	}
	if _, err := Open(Config{Address: netip.MustParsePrefix("10.68.0.2/24"), MTU: 1400}); err == nil {
		t.Fatal("opened a device without a name")
	}
}

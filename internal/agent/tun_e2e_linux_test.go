package agent

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/tunnel"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// A network's TUN device is gn and the last 13 hex digits of its ID, on every
// Agent, and keeps that name. A change of address or MTU takes effect on the
// same interface, with the routes through it; a change the interface refuses
// rebuilds the device under its name, as does recovery from losing it; and a
// second network whose ID ends the same does not take the first's device.
func TestTUNKeepsItsName(t *testing.T) {
	if testing.Short() {
		t.Skip("real TUN end-to-end test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces and TUN devices")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	bin := e2eBuild(t, root, filepath.Join(t.TempDir(), "graphnet"))
	lab := newE2ELab(t, map[string]string{"ctl": bin, "a": bin, "b": bin, "c": bin})
	// c's TUN promotes a secondary address when its primary goes, as a new
	// interface takes from the namespace's default: set explicitly.
	e2eMust(t, e2eInNS(lab.ns["c"], func() error {
		return os.WriteFile("/proc/sys/net/ipv4/conf/default/promote_secondaries", []byte("1"), 0)
	}))
	name := tunnel.NetworkName(e2eNetwork)
	if name != "gn"+e2eNetwork[len(e2eNetwork)-13:] {
		t.Fatalf("network name %q", name)
	}
	cfg := e2eCase{transport: "tcp", mtu: 1400, proxy: true}
	lab.configure(t, cfg)
	// On Linux an Agent routes nothing through its TUN but the prefix route
	// the kernel keeps with its address; a route an administrator adds
	// through it lives as long as the interface.
	_, subnet, _ := net.ParseCIDR("198.51.100.0/24")
	link, err := lab.link["c"].LinkByName(name)
	e2eMust(t, err)
	e2eMust(t, lab.link["c"].RouteAdd(&netlink.Route{LinkIndex: link.Attrs().Index, Dst: subnet}))

	// c's TUN: its index, and that its address, its prefix route and, while
	// it is the same interface, the route added through it are there.
	tun := func(address string, mtu int, added bool) int {
		t.Helper()
		h := lab.link["c"]
		link, err := h.LinkByName(name)
		if err != nil {
			t.Fatalf("c has no %s: %v", name, err)
		}
		index := link.Attrs().Index
		if link.Attrs().MTU != mtu {
			t.Fatalf("%s MTU %d, want %d", name, link.Attrs().MTU, mtu)
		}
		addrs, err := h.AddrList(link, netlink.FAMILY_V4)
		e2eMust(t, err)
		if len(addrs) != 1 || addrs[0].IPNet.String() != address+"/24" {
			t.Fatalf("%s addresses %v, want %s/24 only", name, addrs, address)
		}
		routes, err := h.RouteList(link, netlink.FAMILY_V4)
		e2eMust(t, err)
		var dsts []string
		for _, r := range routes {
			if r.Dst != nil {
				dsts = append(dsts, r.Dst.String())
			}
		}
		wanted := []string{"100.96.0.0/24"}
		if added {
			wanted = append(wanted, "198.51.100.0/24")
		}
		for _, want := range wanted {
			found := false
			for _, d := range dsts {
				found = found || d == want
			}
			if !found {
				t.Fatalf("%s routes %v, want %s through it", name, dsts, want)
			}
		}
		return index
	}
	for _, n := range e2eNodes {
		if _, err := lab.link[n].LinkByName(name); err != nil {
			t.Fatalf("%s has no %s: %v", n, name, err)
		}
	}
	index := tun("100.96.0.3", 1400, true)

	t.Run("MTU changes in place", func(t *testing.T) {
		cfg.mtu = 1300
		lab.configure(t, cfg) // ends with an echo from a to c across both hops
		if got := tun("100.96.0.3", 1300, true); got != index {
			t.Fatalf("%s rebuilt: index %d, was %d", name, got, index)
		}
	})
	t.Run("address changes in place", func(t *testing.T) {
		cfg.addresses = map[string]string{"c": "100.96.0.33"}
		lab.configure(t, cfg)
		if got := tun("100.96.0.33", 1300, true); got != index {
			t.Fatalf("%s rebuilt: index %d, was %d", name, got, index)
		}
	})
	t.Run("a refused change rebuilds", func(t *testing.T) {
		// The interface has the next address already: the change in place
		// fails to add it, and a rebuilt device takes the configuration.
		link, err := lab.link["c"].LinkByName(name)
		e2eMust(t, err)
		_, ipnet, _ := net.ParseCIDR("100.96.0.34/24")
		ipnet.IP = net.ParseIP("100.96.0.34").To4()
		e2eMust(t, lab.link["c"].AddrAdd(link, &netlink.Addr{IPNet: ipnet}))
		cfg.addresses = map[string]string{"c": "100.96.0.34"}
		lab.configure(t, cfg)
		got := tun("100.96.0.34", 1300, false)
		if got == index {
			t.Fatalf("%s kept index %d: not rebuilt", name, got)
		}
		if logs := lab.logLines("c", "rebuilding it"); !strings.Contains(logs, "file exists") {
			t.Fatalf("c did not rebuild after the refused change:\n%s", logs)
		}
		index = got
	})
	t.Run("recovery keeps the name", func(t *testing.T) {
		link, err := lab.link["c"].LinkByName(name)
		e2eMust(t, err)
		e2eMust(t, lab.link["c"].LinkDel(link))
		e2eUntil(t, "c's TUN back under "+name, 15*time.Second, func() bool {
			link, err := lab.link["c"].LinkByName(name)
			return err == nil && link.Attrs().Index != index && link.Attrs().OperState != netlink.OperDown
		})
		e2eUntil(t, "ICMP echo from a to c after recovery", 15*time.Second, func() bool { return lab.ping("a", "100.96.0.34") })
		index = tun("100.96.0.34", 1300, false)
	})
	t.Run("a network ending the same", func(t *testing.T) {
		other := "ccccccccccccccccccc" + e2eNetwork[len(e2eNetwork)-13:]
		if tunnel.NetworkName(other) != name {
			t.Fatalf("names %s and %s", tunnel.NetworkName(other), name)
		}
		nodes := []map[string]any{}
		for _, n := range e2eNodes {
			nodes = append(nodes, map[string]any{"id": e2eUUID5(other, n), "name": n, "agent_id": lab.ids[n], "address": strings.Replace(e2eOver[n], "100.96.", "100.97.", 1)})
		}
		body := map[string]any{"id": other, "name": "same-suffix", "cidr": "100.97.0.0/24", "mtu": 1400, "nodes": nodes, "edges": []map[string]any{}}
		e2eMust(t, lab.api("networks", "POST", body, nil))
		e2eUntil(t, "every Agent refusing the second network's TUN", 20*time.Second, func() bool {
			reports, err := lab.telemetry()
			if err != nil || len(reports) != 3 {
				return false
			}
			for _, r := range reports {
				if !strings.Contains(r.ConfigError, "create TUN "+name) || !strings.Contains(r.ConfigError, unix.EBUSY.Error()) {
					return false
				}
			}
			return true
		})
		if got := tun("100.96.0.34", 1300, false); got != index {
			t.Fatalf("%s replaced by the second network: index %d, was %d", name, got, index)
		}
		e2eUntil(t, "ICMP echo from a to c on the first network", 8*time.Second, func() bool { return lab.ping("a", "100.96.0.34") })
	})
}

//go:build linux

package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// TestWireE2E runs production controller and Agent binaries in network
// namespaces with native TUN devices: three Agents a-b-c on one bridge, with
// a and c unable to reach each other except through b. It checks the compact
// wire format on the bridge, forwarding over every transport, MTU transitions,
// bidirectional throughput, and punched TCP reuse across networks.

const (
	e2ePort        = 24752
	e2eMetricsPort = "9464"
	e2eCtl         = "10.250.0.1"
	e2eNetwork     = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb1"
)

var (
	e2eNodes = []string{"a", "b", "c"}
	e2eV4    = map[string]string{"a": "10.250.0.11", "b": "10.250.0.12", "c": "10.250.0.13"}
	e2eV6    = map[string]string{"a": "fd42:250::11", "b": "fd42:250::12", "c": "fd42:250::13"}
	e2eOver  = map[string]string{"a": "100.96.0.1", "b": "100.96.0.2", "c": "100.96.0.3"}
)

func TestWireE2E(t *testing.T) {
	if testing.Short() {
		t.Skip("real TUN end-to-end test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces and TUN devices")
	}
	dir := t.TempDir()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	bin := e2eBuild(t, root, filepath.Join(dir, "graphnet"))
	lab := newE2ELab(t, map[string]string{"ctl": bin, "a": bin, "b": bin, "c": bin})
	lab.exercise(t, true, true)
}

func e2eBuild(t *testing.T, dir, out string) string {
	t.Helper()
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(goBin, "build", "-o", out, "./cmd/graphnet")
	cmd.Dir = dir
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", dir, err, output)
	}
	return out
}

// e2eInNS runs fn on a thread in ns. Sockets and processes created by fn stay
// in ns. The thread is never unlocked, so it exits with the goroutine.
func e2eInNS(ns netns.NsHandle, fn func() error) error {
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		if err := netns.Set(ns); err != nil {
			done <- err
			return
		}
		done <- fn()
	}()
	return <-done
}

func e2eNewNS() (netns.NsHandle, error) {
	type result struct {
		ns  netns.NsHandle
		err error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		ns, err := netns.New()
		done <- result{ns, err}
	}()
	r := <-done
	return r.ns, r.err
}

func e2eHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// e2eUUID5 is RFC 4122 version 5: stable node and edge IDs across updates.
func e2eUUID5(namespace, name string) string {
	ns, err := hex.DecodeString(namespace)
	if err != nil {
		panic(err)
	}
	sum := sha1.Sum(append(ns, name...))
	sum[6] = sum[6]&0x0f | 0x50
	sum[8] = sum[8]&0x3f | 0x80
	return hex.EncodeToString(sum[:16])
}

func e2eUntil(t *testing.T, what string, timeout time.Duration, fn func() bool) {
	t.Helper()
	end := time.Now().Add(timeout)
	for time.Now().Before(end) {
		if fn() {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	t.Fatalf("timeout after %s: %s", timeout, what)
}

func e2ePayload(size int) []byte {
	p := make([]byte, size)
	for i := range p {
		p[i] = byte(i % 251)
	}
	return p
}

type e2eTelemetry struct {
	AgentID         string `json:"agent_id"`
	Connected       bool   `json:"connected"`
	AppliedRevision uint64 `json:"applied_revision"`
	ConfigError     string `json:"config_error"`
	Links           []struct {
		NetworkID string `json:"network_id"`
		EdgeID    string `json:"edge_id"`
		Transport string `json:"transport"`
		Remote    string `json:"remote"`
		Active    bool   `json:"active"`
		Healthy   bool   `json:"healthy"`
	} `json:"links"`
	Counters map[string]uint64 `json:"counters"`
}

type e2eLab struct {
	dir     string
	token   string
	ca      string
	bins    map[string]string
	hub     netns.NsHandle
	hubLink *netlink.Handle
	ns      map[string]netns.NsHandle
	link    map[string]*netlink.Handle
	ids     map[string]string
	client  *http.Client
	created bool
	procs   []*exec.Cmd
	exited  []chan struct{}
	// agents are how each node's Agent was started, and its process.
	agents map[string]*e2eAgent
}

// e2eAgent is a node's Agent: its command line and environment, and the
// index of its process in procs.
type e2eAgent struct {
	args, env []string
	proc      int
}

// e2eTmpfs mounts a tmpfs of the test's own for the lab's data: the
// controller commits a write after fsync of its Raft log and store, which
// takes the disk's time, not the lab's. It is unmounted when the test ends,
// after the lab's processes stopped.
func e2eTmpfs(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	e2eMust(t, unix.Mount("tmpfs", dir, "tmpfs", unix.MS_NOSUID|unix.MS_NODEV, "size=1g,mode=0700"))
	t.Cleanup(func() {
		if err := unix.Unmount(dir, 0); err != nil {
			t.Errorf("unmount the lab's tmpfs: %v", err)
		}
	})
	return dir
}

func newE2ELab(t *testing.T, bins map[string]string) *e2eLab {
	t.Helper()
	l := &e2eLab{
		dir: e2eTmpfs(t), token: e2eHex(32), bins: bins,
		ns: map[string]netns.NsHandle{}, link: map[string]*netlink.Handle{}, ids: map[string]string{},
		agents: map[string]*e2eAgent{},
	}
	// Cleanups run last-in first-out: diagnostics, then processes, then namespaces.
	t.Cleanup(l.closeNamespaces)
	t.Cleanup(l.stopAll)
	t.Cleanup(func() {
		if t.Failed() {
			l.diagnose(t)
		}
	})

	var err error
	if l.hub, err = e2eNewNS(); err != nil {
		t.Fatal(err)
	}
	if l.hubLink, err = netlink.NewHandleAt(l.hub); err != nil {
		t.Fatal(err)
	}
	h := l.hubLink
	e2eMust(t, e2eLinkUp(h, "lo"))
	e2eMust(t, h.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}))
	br, err := h.LinkByName("br0")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(h, br, e2eCtl+"/24", 0))
	e2eMust(t, h.LinkSetUp(br))

	for _, n := range e2eNodes {
		ns, err := e2eNewNS()
		e2eMust(t, err)
		l.ns[n] = ns
		nh, err := netlink.NewHandleAt(ns)
		e2eMust(t, err)
		l.link[n] = nh
		e2eMust(t, h.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "v" + n, MTU: 1500, MasterIndex: br.Attrs().Index},
			PeerName:  "eth0", PeerNamespace: netlink.NsFd(int(ns)),
		}))
		e2eMust(t, e2eLinkUp(h, "v"+n))
		e2eMust(t, e2eLinkUp(nh, "lo"))
		eth0, err := nh.LinkByName("eth0")
		e2eMust(t, err)
		e2eMust(t, nh.LinkSetMTU(eth0, 1500))
		e2eMust(t, nh.LinkSetUp(eth0))
		e2eMust(t, e2eAddrAdd(nh, eth0, e2eV4[n]+"/24", 0))
		e2eMust(t, e2eAddrAdd(nh, eth0, e2eV6[n]+"/64", unix.IFA_F_NODAD))
		// The bridge capture then sees each wire packet, not offload aggregates.
		e2eMust(t, e2eInNS(ns, func() error { return e2eDisableOffloads("eth0") }))
	}
	for n, peer := range map[string]string{"a": "c", "c": "a"} {
		for _, dst := range []string{e2eV4[peer] + "/32", e2eV6[peer] + "/128"} {
			_, ipnet, err := net.ParseCIDR(dst)
			e2eMust(t, err)
			e2eMust(t, l.link[n].RouteAdd(&netlink.Route{Dst: ipnet, Type: unix.RTN_BLACKHOLE}))
		}
	}

	l.spawn(t, "controller", l.hub, []string{
		bins["ctl"], "server", "--data-dir", filepath.Join(l.dir, "ctl"),
		"--listen", e2eCtl + ":8443", "--tls-hosts", e2eCtl, "--metrics-listen", e2eCtl + ":" + e2eMetricsPort,
	}, "GRAPHNET_ADMIN_PASSWORD="+e2eHex(24), "GRAPHNET_API_TOKEN="+l.token)
	l.ca = filepath.Join(l.dir, "ctl", "ca.pem")
	pool := x509.NewCertPool()
	e2eUntil(t, "controller CA", 15*time.Second, func() bool {
		raw, err := os.ReadFile(l.ca)
		return err == nil && pool.AppendCertsFromPEM(raw)
	})
	l.client = &http.Client{Timeout: 4 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (conn net.Conn, err error) {
			err = e2eInNS(l.hub, func() (err error) {
				conn, err = (&net.Dialer{}).DialContext(ctx, network, addr)
				return err
			})
			return conn, err
		},
	}}
	// Reads answer before the controller's Raft cluster has a leader; writes
	// wait for one. The health check answers when it has.
	e2eUntil(t, "controller ready", 15*time.Second, func() bool { return l.api("health", "GET", nil, nil) == nil })

	for _, n := range e2eNodes {
		key := e2eOutput(t, bins[n], nil, "agent", "genkey")
		pub := e2eOutput(t, bins[n], []string{"GRAPHNET_PRIVATE_KEY=" + key}, "agent", "key")
		var state struct {
			Agents []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"agents"`
		}
		e2eMust(t, l.api("agents", "POST", map[string]any{"name": n, "public_key": pub}, &state))
		for _, a := range state.Agents {
			if a.Name == n {
				l.ids[n] = a.ID
			}
		}
		if l.ids[n] == "" {
			t.Fatalf("agent %s missing from controller state", n)
		}
		manual := []map[string]string{}
		for _, transport := range []string{"ws", "tcp", "udp"} {
			url := fmt.Sprintf("%s://%s:%d", transport, e2eV4[n], e2ePort)
			if transport == "ws" {
				url += "/gn"
			}
			manual = append(manual, map[string]string{"id": e2eHex(16), "transport": transport, "source": "manual", "url": url})
		}
		manual = append(manual, map[string]string{
			"id": e2eHex(16), "transport": "udp", "source": "manual",
			"url": fmt.Sprintf("udp://[%s]:%d", e2eV6[n], e2ePort),
		})
		e2eMust(t, l.api("agents/"+l.ids[n], "PATCH", map[string]any{"manual_endpoints": manual}, nil))
		l.agents[n] = &e2eAgent{args: []string{
			bins[n], "agent", "run", "--server", "https://" + e2eCtl + ":8443",
			"--ca", l.ca, "--data-dir", filepath.Join(l.dir, n),
		}, env: []string{"GRAPHNET_PRIVATE_KEY=" + key}, proc: len(l.procs)}
		l.spawn(t, n, l.ns[n], l.agents[n].args, l.agents[n].env...)
	}
	e2eUntil(t, "all three Agents connected", 15*time.Second, func() bool {
		reports, err := l.telemetry()
		connected := 0
		for _, r := range reports {
			if r.Connected {
				connected++
			}
		}
		return err == nil && connected == 3
	})
	return l
}

func e2eMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func e2eLinkUp(h *netlink.Handle, name string) error {
	link, err := h.LinkByName(name)
	if err != nil {
		return err
	}
	return h.LinkSetUp(link)
}

func e2eAddrAdd(h *netlink.Handle, link netlink.Link, cidr string, flags int) error {
	addr, err := netlink.ParseAddr(cidr)
	if err != nil {
		return err
	}
	addr.Flags = flags
	return h.AddrAdd(link, addr)
}

// e2eDisableOffloads turns TSO, GSO and GRO off with the ethtool ioctl.
func e2eDisableOffloads(name string) error {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	type ethtoolValue struct{ cmd, data uint32 }
	type ifreq struct {
		name [unix.IFNAMSIZ]byte
		data unsafe.Pointer
		_    [16]byte
	}
	for _, cmd := range []uint32{unix.ETHTOOL_STSO, unix.ETHTOOL_SGSO, unix.ETHTOOL_SGRO} {
		value := ethtoolValue{cmd: cmd}
		req := ifreq{data: unsafe.Pointer(&value)}
		copy(req.name[:], name)
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCETHTOOL, uintptr(unsafe.Pointer(&req))); errno != 0 {
			return fmt.Errorf("ethtool %#x on %s: %w", cmd, name, errno)
		}
		runtime.KeepAlive(&value)
	}
	return nil
}

func e2eOutput(t *testing.T, bin string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(bin, args...)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %v: %v", bin, args, err)
	}
	return strings.TrimSpace(string(out))
}

func (l *e2eLab) spawn(t *testing.T, name string, ns netns.NsHandle, args []string, env ...string) {
	t.Helper()
	log, err := os.Create(filepath.Join(l.dir, name+".log"))
	e2eMust(t, err)
	defer log.Close()
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.Env = append(os.Environ(), env...)
	e2eMust(t, e2eInNS(ns, cmd.Start))
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	l.procs = append(l.procs, cmd)
	l.exited = append(l.exited, exited)
}

func (l *e2eLab) stopAll() {
	for i := len(l.procs) - 1; i >= 0; i-- {
		_ = l.procs[i].Process.Signal(syscall.SIGTERM)
		select {
		case <-l.exited[i]:
		case <-time.After(3 * time.Second):
			_ = l.procs[i].Process.Kill()
			<-l.exited[i]
		}
	}
}

func (l *e2eLab) closeNamespaces() {
	for _, h := range l.link {
		h.Close()
	}
	if l.hubLink != nil {
		l.hubLink.Close()
	}
	for _, ns := range l.ns {
		_ = ns.Close()
	}
	if l.hub.IsOpen() {
		_ = l.hub.Close()
	}
}

func (l *e2eLab) diagnose(t *testing.T) {
	if l.client != nil {
		if reports, err := l.telemetry(); err == nil {
			for _, r := range reports {
				links := []string{}
				for _, link := range r.Links {
					links = append(links, fmt.Sprintf("net=..%s %s active=%v healthy=%v remote=%s",
						link.NetworkID[len(link.NetworkID)-1:], link.Transport, link.Active, link.Healthy, link.Remote))
				}
				handshake := map[string]uint64{}
				for k, v := range r.Counters {
					if strings.HasPrefix(k, "handshake") && v != 0 {
						handshake[k] = v
					}
				}
				t.Logf("telemetry agent=%s revision=%d links=%v handshake=%v", r.AgentID, r.AppliedRevision, links, handshake)
			}
		}
	}
	for _, n := range e2eNodes {
		if h := l.link[n]; h != nil {
			routes, _ := h.RouteList(nil, netlink.FAMILY_ALL)
			t.Logf("routes in %s: %v", n, routes)
		}
	}
	for _, name := range []string{"controller", "a", "b", "c"} {
		raw, err := os.ReadFile(filepath.Join(l.dir, name+".log"))
		if err != nil {
			continue
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		if len(lines) > 8 {
			lines = lines[len(lines)-8:]
		}
		t.Logf("last lines of %s log:\n%s", name, strings.Join(lines, "\n"))
	}
}

func (l *e2eLab) api(path, method string, body, out any) error {
	for range 20 {
		var reader io.Reader
		ifMatch := ""
		if body != nil {
			var state struct {
				Revision uint64 `json:"revision"`
			}
			if err := l.api("state", "GET", nil, &state); err != nil {
				return err
			}
			raw, err := json.Marshal(body)
			if err != nil {
				return err
			}
			reader, ifMatch = bytes.NewReader(raw), fmt.Sprintf("%q", fmt.Sprint(state.Revision))
		}
		req, err := http.NewRequest(method, "https://"+e2eCtl+":8443/api/v1/"+path, reader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+l.token)
		req.Header.Set("Content-Type", "application/json")
		if ifMatch != "" {
			req.Header.Set("If-Match", ifMatch)
		}
		resp, err := l.client.Do(req)
		if err != nil {
			return err
		}
		raw, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return err
		}
		if (resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusPreconditionFailed) &&
			bytes.Contains(raw, []byte("configuration changed")) {
			continue
		}
		if resp.StatusCode >= 300 {
			return fmt.Errorf("%s %s: %d %.160s", method, path, resp.StatusCode, raw)
		}
		if out != nil && len(raw) > 0 {
			return json.Unmarshal(raw, out)
		}
		return nil
	}
	return errors.New("revision conflict")
}

func (l *e2eLab) telemetry() ([]e2eTelemetry, error) {
	var reports []e2eTelemetry
	err := l.api("telemetry", "GET", nil, &reports)
	return reports, err
}

type e2eCase struct {
	transport          string
	mtu                int
	proxy, punch, ipv6 bool
	network            string
	// failover is the Network's failover time in milliseconds, 0 for the
	// default; disabled names the edges ("ab", "bc") configured off, which
	// configure then does not wait for.
	failover uint32
	disabled []string
	// addresses replace nodes' overlay addresses.
	addresses map[string]string
}

// configure creates or updates the Network a-b-c with one transport, and
// waits until all four Link ends are healthy, every TUN has the Network MTU
// and a reaches c across both hops.
func (l *e2eLab) configure(t *testing.T, c e2eCase) {
	t.Helper()
	network := c.network
	if network == "" {
		network = e2eNetwork
	}
	addr := func(n string) string {
		if a := c.addresses[n]; a != "" {
			return a
		}
		if network != e2eNetwork {
			return strings.Replace(e2eOver[n], "100.96.", "100.97.", 1)
		}
		return e2eOver[n]
	}
	cidr := "100.96.0.0/24"
	if network != e2eNetwork {
		cidr = "100.97.0.0/24"
	}
	nodes := []map[string]any{}
	for _, n := range e2eNodes {
		nodes = append(nodes, map[string]any{"id": e2eUUID5(network, n), "name": n, "agent_id": l.ids[n], "address": addr(n)})
	}
	edges := []map[string]any{}
	for _, pair := range []string{"ab", "bc"} {
		edges = append(edges, map[string]any{
			"id": e2eUUID5(network, pair), "a": e2eUUID5(network, pair[:1]), "b": e2eUUID5(network, pair[1:]),
			"weight": 1, "enabled": !slices.Contains(c.disabled, pair), "transports": []string{c.transport},
			"methods": map[string]bool{"ipv4_direct": !(c.punch || c.ipv6), "ipv6_direct": c.ipv6, "hole_punch": c.punch},
		})
	}
	body := map[string]any{
		"id": network, "name": "wire" + network[len(network)-1:], "cidr": cidr, "mtu": c.mtu,
		"tcp_proxy": c.proxy, "key_exchange": "x25519-mlkem768", "cipher": "aes-128-gcm",
		"nodes": nodes, "edges": edges,
	}
	if c.failover != 0 {
		body["failover_time_ms"] = c.failover
	}
	path, method := "networks", "POST"
	if l.created && network == e2eNetwork {
		path, method = "networks/"+network, "PUT"
	}
	var state struct {
		Revision uint64 `json:"revision"`
	}
	e2eMust(t, l.api(path, method, body, &state))
	l.created = true
	if len(c.disabled) > 0 {
		e2eUntil(t, fmt.Sprintf("revision %d applied", state.Revision), 15*time.Second, func() bool {
			reports, err := l.telemetry()
			if err != nil || len(reports) != 3 {
				return false
			}
			for _, r := range reports {
				if r.AppliedRevision < state.Revision {
					return false
				}
			}
			return true
		})
		return
	}

	e2eUntil(t, fmt.Sprintf("4 healthy %s Link ends on 2 edges (mtu=%d proxy=%v punch=%v)", c.transport, c.mtu, c.proxy, c.punch), 30*time.Second, func() bool {
		reports, err := l.telemetry()
		if err != nil || len(reports) != 3 {
			return false
		}
		edges, links := map[string]bool{}, 0
		for _, r := range reports {
			if r.AppliedRevision < state.Revision {
				return false
			}
			for _, link := range r.Links {
				if link.NetworkID == network && link.Active && link.Healthy && link.Transport == c.transport {
					edges[link.EdgeID] = true
					links++
				}
			}
		}
		return len(edges) == 2 && links == 4
	})
	for _, n := range e2eNodes {
		mtu, name, err := l.tunOf(n, addr(n))
		e2eMust(t, err)
		if mtu != c.mtu || !strings.HasPrefix(name, "gn") {
			t.Fatalf("%s TUN %q has MTU %d, want a gn* device with MTU %d", n, name, mtu, c.mtu)
		}
	}
	e2eUntil(t, "ICMP echo from a to "+addr("c")+" across both hops", 8*time.Second, func() bool { return l.ping("a", addr("c")) })
}

func (l *e2eLab) tunOf(n, address string) (int, string, error) {
	addrs, err := l.link[n].AddrList(nil, netlink.FAMILY_V4)
	if err != nil {
		return 0, "", err
	}
	for _, a := range addrs {
		if a.IP.String() == address {
			link, err := l.link[n].LinkByIndex(a.LinkIndex)
			if err != nil {
				return 0, "", err
			}
			return link.Attrs().MTU, link.Attrs().Name, nil
		}
	}
	return 0, "", fmt.Errorf("%s has no device with %s", n, address)
}

func (l *e2eLab) ping(n, dest string) bool {
	var conn *icmp.PacketConn
	if err := e2eInNS(l.ns[n], func() (err error) {
		conn, err = icmp.ListenPacket("ip4:icmp", "0.0.0.0")
		return err
	}); err != nil {
		return false
	}
	defer conn.Close()
	id := os.Getpid() & 0xffff
	msg := icmp.Message{Type: ipv4.ICMPTypeEcho, Body: &icmp.Echo{ID: id, Seq: 1, Data: []byte("graphnet-e2e")}}
	raw, err := msg.Marshal(nil)
	if err != nil {
		return false
	}
	if _, err := conn.WriteTo(raw, &net.IPAddr{IP: net.ParseIP(dest)}); err != nil {
		return false
	}
	_ = conn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1500)
	for {
		n, peer, err := conn.ReadFrom(buf)
		if err != nil {
			return false
		}
		reply, err := icmp.ParseMessage(1, buf[:n])
		if err == nil && reply.Type == ipv4.ICMPTypeEchoReply && peer.String() == dest {
			if echo, ok := reply.Body.(*icmp.Echo); ok && echo.ID == id {
				return true
			}
		}
	}
}

func e2eSockopts(udp bool) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var err error
		if cerr := c.Control(func(fd uintptr) {
			err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			if err == nil && udp {
				// Never let the sender's kernel fragment: the datagram must fit the TUN MTU.
				err = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
			}
		}); cerr != nil {
			return cerr
		}
		return err
	}
}

// echo sends size bytes from an application socket in src to one in dst and
// back, checking every byte both ways.
func (l *e2eLab) echo(t *testing.T, proto string, size int, src, dst string, secondary bool) {
	t.Helper()
	address := e2eOver[dst]
	if secondary {
		address = strings.Replace(address, "100.96.", "100.97.", 1)
	}
	target := net.JoinHostPort(address, "7000")
	payload := e2ePayload(size)
	udp := proto == "udp"
	var listener net.Listener
	var packet net.PacketConn
	e2eMust(t, e2eInNS(l.ns[dst], func() (err error) {
		lc := net.ListenConfig{Control: e2eSockopts(udp)}
		if udp {
			packet, err = lc.ListenPacket(context.Background(), "udp4", target)
		} else {
			listener, err = lc.Listen(context.Background(), "tcp4", target)
		}
		return err
	}))
	served := make(chan error, 1)
	go func() {
		if udp {
			defer packet.Close()
			_ = packet.SetDeadline(time.Now().Add(6 * time.Second))
			buf := make([]byte, 65535)
			n, peer, err := packet.ReadFrom(buf)
			if err == nil && !bytes.Equal(buf[:n], payload) {
				err = fmt.Errorf("UDP payload corrupt at %s: %d bytes, want %d", dst, n, size)
			}
			if err == nil {
				_, err = packet.WriteTo(buf[:n], peer)
			}
			served <- err
			return
		}
		defer listener.Close()
		_ = listener.(*net.TCPListener).SetDeadline(time.Now().Add(6 * time.Second))
		conn, err := listener.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		got := make([]byte, size)
		if _, err = io.ReadFull(conn, got); err == nil && !bytes.Equal(got, payload) {
			err = fmt.Errorf("TCP payload corrupt at %s", dst)
		}
		if err == nil {
			_, err = conn.Write(got)
		}
		served <- err
	}()

	network := "tcp4"
	if udp {
		network = "udp4"
	}
	var conn net.Conn
	e2eMust(t, e2eInNS(l.ns[src], func() (err error) {
		conn, err = (&net.Dialer{Timeout: 6 * time.Second, Control: e2eSockopts(udp)}).Dial(network, target)
		return err
	}))
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("%s %d bytes %s->%s: send: %v", proto, size, src, dst, err)
	}
	got := make([]byte, size)
	var err error
	if udp {
		buf := make([]byte, 65535)
		var n int
		if n, err = conn.Read(buf); err == nil {
			got = buf[:n]
		}
	} else {
		_, err = io.ReadFull(conn, got)
	}
	if err != nil {
		t.Fatalf("%s %d bytes %s->%s: reply: %v", proto, size, src, dst, err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("%s %d bytes %s->%s: reply corrupt", proto, size, src, dst)
	}
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("%s %d bytes %s->%s: server: %v", proto, size, src, dst, err)
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("%s %d bytes %s->%s: server did not finish", proto, size, src, dst)
	}
}

// throughput runs a->c and c->a TCP transfers concurrently for 3 seconds and
// requires traffic in both directions.
func (l *e2eLab) throughput(t *testing.T) {
	t.Helper()
	const window = 3 * time.Second
	target := net.JoinHostPort(e2eOver["c"], "5201")
	var listener net.Listener
	e2eMust(t, e2eInNS(l.ns["c"], func() (err error) {
		listener, err = net.Listen("tcp4", target)
		return err
	}))
	defer listener.Close()
	blast := func(c net.Conn) error {
		buf := make([]byte, 128<<10)
		for end := time.Now().Add(window); time.Now().Before(end); {
			if _, err := c.Write(buf); err != nil {
				return err
			}
		}
		return c.(*net.TCPConn).CloseWrite()
	}
	served := make(chan error, 2)
	go func() {
		for range 2 {
			conn, err := listener.Accept()
			if err != nil {
				served <- err
				continue
			}
			go func() {
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(window + 10*time.Second))
				mode := make([]byte, 1)
				if _, err := io.ReadFull(conn, mode); err != nil {
					served <- err
					return
				}
				if mode[0] == 'd' {
					served <- blast(conn)
					return
				}
				n, err := io.Copy(io.Discard, conn)
				if err == nil {
					err = binary.Write(conn, binary.BigEndian, uint64(n))
				}
				served <- err
			}()
		}
	}()
	dial := func(mode byte) net.Conn {
		var conn net.Conn
		e2eMust(t, e2eInNS(l.ns["a"], func() (err error) {
			conn, err = (&net.Dialer{Timeout: 3 * time.Second}).Dial("tcp4", target)
			return err
		}))
		_ = conn.SetDeadline(time.Now().Add(window + 10*time.Second))
		if _, err := conn.Write([]byte{mode}); err != nil {
			t.Fatal(err)
		}
		return conn
	}
	up, down := dial('u'), dial('d')
	defer up.Close()
	defer down.Close()
	var upBytes, downBytes uint64
	var upErr, downErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		if upErr = blast(up); upErr == nil {
			upErr = binary.Read(up, binary.BigEndian, &upBytes)
		}
	}()
	go func() {
		defer wg.Done()
		n, err := io.Copy(io.Discard, down)
		downBytes, downErr = uint64(n), err
	}()
	wg.Wait()
	for range 2 {
		if err := <-served; err != nil {
			t.Fatalf("throughput server: %v", err)
		}
	}
	if upErr != nil || downErr != nil {
		t.Fatalf("throughput: a->c %v, c->a %v", upErr, downErr)
	}
	mbit := func(n uint64) float64 { return float64(n) * 8 / 1e6 / window.Seconds() }
	t.Logf("TCP throughput over the overlay, both directions at once: a->c %.0f Mbit/s, c->a %.0f Mbit/s", mbit(upBytes), mbit(downBytes))
	if upBytes == 0 || downBytes == 0 {
		t.Fatal("no traffic in one direction")
	}
}

// e2eCapture records every frame on the bridge port of a, like tcpdump.
type e2eCapture struct {
	fd     int
	stop   atomic.Bool
	done   chan struct{}
	frames [][]byte
}

func (l *e2eLab) startCapture(t *testing.T) *e2eCapture {
	t.Helper()
	port, err := l.hubLink.LinkByName("va")
	e2eMust(t, err)
	c := &e2eCapture{done: make(chan struct{})}
	e2eMust(t, e2eInNS(l.hub, func() (err error) {
		// Protocol 0 receives nothing until bound to the one interface.
		if c.fd, err = unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, 0); err != nil {
			return err
		}
		_ = unix.SetsockoptInt(c.fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 16<<20)
		if err = unix.SetsockoptTimeval(c.fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 100000}); err != nil {
			return err
		}
		return unix.Bind(c.fd, &unix.SockaddrLinklayer{Protocol: e2eHtons(unix.ETH_P_ALL), Ifindex: port.Attrs().Index})
	}))
	go func() {
		defer close(c.done)
		buf := make([]byte, 65536)
		for !c.stop.Load() {
			n, _, err := unix.Recvfrom(c.fd, buf, 0)
			if err != nil {
				if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
					continue
				}
				return
			}
			c.frames = append(c.frames, bytes.Clone(buf[:n]))
		}
	}()
	return c
}

func e2eHtons(v uint16) uint16 { return v<<8 | v>>8 }

// finish stops the capture, drains any frames still queued in the socket, and
// verifies the kernel dropped none.
func (c *e2eCapture) finish(t *testing.T) [][]byte {
	t.Helper()
	c.stop.Store(true)
	<-c.done
	buf := make([]byte, 65536)
	for {
		n, _, err := unix.Recvfrom(c.fd, buf, unix.MSG_DONTWAIT)
		if err != nil {
			break
		}
		c.frames = append(c.frames, bytes.Clone(buf[:n]))
	}
	stats, err := unix.GetsockoptTpacketStats(c.fd, unix.SOL_PACKET, unix.PACKET_STATISTICS)
	unix.Close(c.fd)
	e2eMust(t, err)
	if stats.Drops != 0 {
		t.Fatalf("packet capture lost %d frames in the kernel", stats.Drops)
	}
	return c.frames
}

type e2ePacket struct {
	src, dst         netip.Addr
	fragment         bool
	proto            uint8
	srcPort, dstPort uint16
	seq              uint32
	syn              bool
	payload          []byte
}

func e2eParse(frame []byte) (e2ePacket, bool) {
	var p e2ePacket
	if len(frame) < 14 {
		return p, false
	}
	b := frame[14:]
	var l4 []byte
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case 0x0800:
		if len(b) < 20 {
			return p, false
		}
		ihl, total := int(b[0]&0x0f)*4, int(binary.BigEndian.Uint16(b[2:4]))
		if total > len(b) || ihl < 20 || ihl > total {
			return p, false
		}
		p.fragment = b[6]&0x20 != 0 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0
		p.proto = b[9]
		p.src, _ = netip.AddrFromSlice(b[12:16])
		p.dst, _ = netip.AddrFromSlice(b[16:20])
		l4 = b[ihl:total]
	case 0x86dd:
		if len(b) < 40 {
			return p, false
		}
		end := 40 + int(binary.BigEndian.Uint16(b[4:6]))
		if end > len(b) {
			return p, false
		}
		p.proto = b[6]
		p.fragment = p.proto == 44
		p.src, _ = netip.AddrFromSlice(b[8:24])
		p.dst, _ = netip.AddrFromSlice(b[24:40])
		l4 = b[40:end]
	default:
		return p, false
	}
	switch {
	case p.proto == unix.IPPROTO_UDP && len(l4) >= 8:
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		p.payload = l4[8:]
	case p.proto == unix.IPPROTO_TCP && len(l4) >= 20:
		offset := int(l4[12]>>4) * 4
		if offset < 20 || offset > len(l4) {
			return p, false
		}
		p.srcPort, p.dstPort = binary.BigEndian.Uint16(l4[0:2]), binary.BigEndian.Uint16(l4[2:4])
		p.seq = binary.BigEndian.Uint32(l4[4:8])
		p.syn = l4[13]&0x02 != 0
		p.payload = l4[offset:]
	}
	return p, true
}

// verifyWire checks the captured traffic of b: no outer IP fragments, and at
// least a request and a reply whose carrier frame is exactly the size the
// wire format gives for a full TUN packet.
func (l *e2eLab) verifyWire(t *testing.T, frames [][]byte, transport string, payload int, compact, proxy bool) {
	t.Helper()
	b4, b6 := netip.MustParseAddr(e2eV4["b"]), netip.MustParseAddr(e2eV6["b"])
	var packets []e2ePacket
	for _, frame := range frames {
		p, ok := e2eParse(frame)
		if !ok || (p.src != b4 && p.dst != b4 && p.src != b6 && p.dst != b6) {
			continue
		}
		if p.fragment {
			t.Fatalf("outer IP fragment %s -> %s on the wire", p.src, p.dst)
		}
		if p.srcPort == e2ePort || p.dstPort == e2ePort {
			packets = append(packets, p)
		}
	}
	switch transport {
	case "udp":
		target := payload + 27
		if compact {
			target = payload + 22
		}
		hits, sizes := 0, []int{}
		for _, p := range packets {
			if p.proto != unix.IPPROTO_UDP {
				continue
			}
			sizes = append(sizes, len(p.payload))
			if len(p.payload) == target && (compact && p.payload[0] >= 128 || !compact && p.payload[0] == 3) {
				hits++
			}
		}
		t.Logf("UDP carrier datagrams of %d bytes (TUN MTU %d, %s framing): %d", target, payload, e2eFraming(compact), hits)
		if hits < 2 {
			if len(sizes) > 25 {
				sizes = sizes[len(sizes)-25:]
			}
			t.Fatalf("want a request and a reply of %d bytes, last sizes %v", target, sizes)
		}
	case "tcp":
		target := payload + 24
		switch {
		case proxy && compact:
			target = payload + 38
		case proxy:
			target = payload + 41
		case compact:
			target = payload + 20
		}
		type direction struct {
			src, dst         netip.Addr
			srcPort, dstPort uint16
		}
		type segment struct {
			offset int64
			data   []byte
		}
		synSeq := map[direction]uint32{}
		for _, p := range packets {
			if p.proto == unix.IPPROTO_TCP && p.syn {
				d := direction{p.src, p.dst, p.srcPort, p.dstPort}
				synSeq[d] = p.seq + 1
			}
		}
		streams := map[direction][]segment{}
		for _, p := range packets {
			if p.proto != unix.IPPROTO_TCP || len(p.payload) == 0 {
				continue
			}
			d := direction{p.src, p.dst, p.srcPort, p.dstPort}
			base, ok := synSeq[d]
			if !ok {
				// Ignore residual traffic from a prior step's closing connection
				// whose handshake and compact-framing switch happened before capture.
				continue
			}
			streams[d] = append(streams[d], segment{offset: int64(int32(p.seq - base)), data: p.payload})
		}
		hits := 0
		for _, segments := range streams {
			sort.Slice(segments, func(i, j int) bool {
				if segments[i].offset != segments[j].offset {
					return segments[i].offset < segments[j].offset
				}
				return len(segments[i].data) > len(segments[j].data)
			})
			var raw []byte
			var cur int64
			for _, s := range segments {
				end := s.offset + int64(len(s.data))
				if end <= cur {
					continue
				}
				if s.offset > cur {
					break
				}
				raw = append(raw, s.data[cur-s.offset:]...)
				cur = end
			}
			hits += e2eCountFrames(raw, compact, target)
		}
		t.Logf("TCP carrier frames of %d bytes (TUN packet %d, %s framing, proxy=%v): %d", target, payload, e2eFraming(compact), proxy, hits)
		if hits < 2 {
			t.Fatalf("want a request and a reply frame of %d bytes, found %d (streams=%d)", target, hits, len(streams))
		}
	}
}

func e2eFraming(compact bool) string {
	if compact {
		return "compact"
	}
	return "legacy"
}

// e2eCountFrames walks one direction of a carrier byte stream from byte 0
// frame by frame and counts complete frames of target bytes in the expected
// framing. Four zero bytes switch a stream to compact framing, where three
// zero bytes escape a legacy frame.
func e2eCountFrames(raw []byte, compact bool, target int) int {
	hits, pos, short := 0, 0, false
	for pos < len(raw) {
		if !short && pos+4 <= len(raw) && bytes.Equal(raw[pos:pos+4], make([]byte, 4)) {
			short = true
			pos += 4
			continue
		}
		var length int
		if short && pos+3 <= len(raw) && !bytes.Equal(raw[pos:pos+3], make([]byte, 3)) {
			length = 3 + int(uint32(raw[pos])<<16|uint32(raw[pos+1])<<8|uint32(raw[pos+2]))&16383
		} else {
			if short {
				pos += 3
			}
			if pos+6 > len(raw) {
				break
			}
			length = 6 + int(binary.BigEndian.Uint16(raw[pos+4:pos+6]))
		}
		if pos+length > len(raw) {
			break
		}
		if short == compact && length == target {
			hits++
		}
		pos += length
	}
	return hits
}

func (l *e2eLab) punchSockets(n string) (int, error) {
	count := 0
	err := e2eInNS(l.ns[n], func() error {
		for _, family := range []uint8{unix.AF_INET, unix.AF_INET6} {
			sockets, err := netlink.SocketDiagTCP(family)
			if err != nil {
				return err
			}
			for _, s := range sockets {
				if s.State == netlink.TCP_ESTABLISHED && s.ID.SourcePort == e2ePort && s.ID.DestinationPort == e2ePort {
					count++
				}
			}
		}
		return nil
	})
	return count, err
}

// exercise runs every case in order; each later case reconfigures the same
// Network, so the first failure ends the profile.
func (l *e2eLab) exercise(t *testing.T, compact, full bool) {
	mib := 1 << 20
	udpMTU := 1425
	if compact {
		udpMTU = 1430
	}
	for _, c := range []e2eCase{
		{transport: "udp", mtu: udpMTU, ipv6: true},
		{transport: "tcp", mtu: 9000},
	} {
		name := fmt.Sprintf("%s_mtu%d_%s_wire", c.transport, c.mtu, e2eFraming(compact))
		if !t.Run(name, func(t *testing.T) {
			capture := l.startCapture(t)
			l.configure(t, c)
			l.echo(t, "udp", c.mtu-28, "a", "c", false)
			l.verifyWire(t, capture.finish(t), c.transport, c.mtu, compact, false)
			l.echo(t, "tcp", mib, "a", "c", false)
			l.echo(t, "tcp", mib, "c", "a", false)
			if full {
				l.throughput(t)
			}
		}) {
			return
		}
	}
	for _, proxy := range []bool{false, true} {
		for i, mtu := range []int{1440, 9000, 1440} {
			name := fmt.Sprintf("tcp_proxy_%v_step%d_mtu%d", proxy, i+1, mtu)
			if !t.Run(name, func(t *testing.T) {
				c := e2eCase{transport: "tcp", mtu: mtu, proxy: proxy}
				if proxy && mtu == 9000 {
					capture := l.startCapture(t)
					l.configure(t, c)
					l.echo(t, "tcp", 1000, "a", "c", false)
					l.verifyWire(t, capture.finish(t), "tcp", 1000, compact, true)
				} else {
					l.configure(t, c)
				}
				l.echo(t, "udp", mtu-28, "a", "c", false)
				l.echo(t, "tcp", mib, "a", "c", false)
				if full && mtu == 9000 {
					l.throughput(t)
				}
			}) {
				return
			}
		}
	}
	for _, c := range []e2eCase{
		{transport: "ws", mtu: 9000},
		{transport: "ws", mtu: 9000, proxy: true},
		{transport: "tcp", mtu: 9000, punch: true},
		{transport: "tcp", mtu: 9000, proxy: true, punch: true},
	} {
		name := fmt.Sprintf("%s_proxy_%v_punch_%v", c.transport, c.proxy, c.punch)
		if !t.Run(name, func(t *testing.T) {
			l.configure(t, c)
			l.echo(t, "udp", 8972, "a", "c", false)
			l.echo(t, "tcp", mib, "a", "c", false)
		}) {
			return
		}
	}
	if !t.Run("no_mtu_drops_and_b_relayed_proxy_streams", func(t *testing.T) {
		reports, err := l.telemetry()
		e2eMust(t, err)
		for _, r := range reports {
			if r.Counters["mtu_dropped"] != 0 {
				t.Errorf("agent %s dropped %d packets for MTU", r.AgentID, r.Counters["mtu_dropped"])
			}
			if r.AgentID == l.ids["b"] && r.Counters["relay_copied_bytes"]+r.Counters["relay_forwarded_bytes"] == 0 {
				t.Error("b relayed no TCP proxy stream bytes")
			}
		}
	}) {
		return
	}
	if full {
		t.Run("tcp_punch_reused_by_two_networks", func(t *testing.T) {
			// Both Networks must be live at once on the same punched
			// connections; the first must still work after the second goes.
			other := e2eNetwork[:len(e2eNetwork)-1] + "2"
			l.configure(t, e2eCase{transport: "tcp", mtu: 9000, proxy: true, punch: true, network: other})
			l.echo(t, "tcp", mib, "a", "c", false)
			l.echo(t, "tcp", mib, "a", "c", true)
			for _, n := range e2eNodes {
				want := 1
				if n == "b" {
					want = 2
				}
				got, err := l.punchSockets(n)
				e2eMust(t, err)
				if got != want {
					t.Fatalf("%s has %d established punched TCP connections, want %d", n, got, want)
				}
			}
			e2eMust(t, l.api("networks/"+other, "DELETE", map[string]any{}, nil))
			l.echo(t, "tcp", mib, "a", "c", false)
		})
	}
}

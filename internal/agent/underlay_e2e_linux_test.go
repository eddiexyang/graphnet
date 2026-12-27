package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
)

// The underlay lab: a controller with a DNS and a STUN server on the hub; a,
// an exit for 0.0.0.0/0 with SNAT, and the external host ext behind it; b,
// whose only route is its default route, which the host's rules send into
// b's GraphNet interface.
const (
	ulMark    = "0xca6c"
	ulTable   = "51820"
	ulCtlName = "ctl.graphnet.test"
	ulExt     = "203.0.113.10"
	ulExtPort = 8080
	ulSTUN    = "10.250.0.1:3478"
	// ulMappedB is the address the STUN responder reports to b after its rules.
	ulMappedB = "198.18.0.12"
	// ulLeak takes b's unmarked packets to the hub.
	ulLeak     = "gnleak"
	ulNetwork  = "dddddddddddddddddddddddddddddd01"
	ulWindow   = 6 * time.Second
	ulOverlayA = "100.96.0.1"
	ulOverlayB = "100.96.0.2"
)

type underlayLab struct {
	*e2eLab
	mu sync.Mutex
	// dnsFromB and stunFromB are the times b's queries reached the hub.
	dnsFromB, stunFromB []time.Time
	// mappedB, once set, is the address the STUN responder reports to b, as
	// a NAT would, so that b's observed endpoint is not the address of its
	// interface.
	mappedB netip.Addr
	// extPeers are the addresses ext saw connections from.
	extPeers chan netip.Addr
}

// newUnderlayLab starts the lab, with marks the flags of each Agent.
func newUnderlayLab(t *testing.T, flags map[string][]string) *underlayLab {
	t.Helper()
	if testing.Short() {
		t.Skip("real TUN end-to-end test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces and TUN devices")
	}
	root, err := filepath.Abs("../..")
	e2eMust(t, err)
	bin := e2eBuild(t, root, filepath.Join(t.TempDir(), "graphnet"))
	l := &underlayLab{e2eLab: &e2eLab{
		dir: e2eTmpfs(t), token: e2eHex(32), bins: map[string]string{"ctl": bin, "a": bin, "b": bin},
		ns: map[string]netns.NsHandle{}, link: map[string]*netlink.Handle{}, ids: map[string]string{}, agents: map[string]*e2eAgent{},
	}, extPeers: make(chan netip.Addr, 16)}
	t.Cleanup(l.closeNamespaces)
	t.Cleanup(l.stopAll)
	t.Cleanup(func() {
		if t.Failed() {
			l.diagnose(t)
			for _, n := range []string{"a", "b"} {
				if l.link[n] != nil {
					t.Logf("rules in %s:\n%s", n, l.inNS(t, n, "ip", "rule"))
					t.Logf("table %s in %s:\n%s", ulTable, n, l.inNS(t, n, "sh", "-c", "ip route show table "+ulTable+" 2>&1; ip -6 route show table "+ulTable+" 2>&1; true"))
				}
			}
		}
	})

	l.hub, err = e2eNewNS()
	e2eMust(t, err)
	l.hubLink, err = netlink.NewHandleAt(l.hub)
	e2eMust(t, err)
	h := l.hubLink
	e2eMust(t, e2eLinkUp(h, "lo"))
	e2eMust(t, h.LinkAdd(&netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "br0"}}))
	br, err := h.LinkByName("br0")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(h, br, e2eCtl+"/24", 0))
	e2eMust(t, e2eAddrAdd(h, br, "fd42:250::1/64", unix.IFA_F_NODAD))
	e2eMust(t, h.LinkSetUp(br))
	for _, n := range []string{"a", "b", "ext"} {
		ns, err := e2eNewNS()
		e2eMust(t, err)
		l.ns[n] = ns
		l.link[n], err = netlink.NewHandleAt(ns)
		e2eMust(t, err)
		e2eMust(t, e2eLinkUp(l.link[n], "lo"))
	}
	// a and b on the hub's bridge.
	for _, n := range []string{"a", "b"} {
		e2eMust(t, h.LinkAdd(&netlink.Veth{
			LinkAttrs: netlink.LinkAttrs{Name: "v" + n, MTU: 1500, MasterIndex: br.Attrs().Index},
			PeerName:  "eth0", PeerNamespace: netlink.NsFd(int(l.ns[n])),
		}))
		e2eMust(t, e2eLinkUp(h, "v"+n))
		e2eMust(t, e2eLinkUp(l.link[n], "eth0"))
	}
	eth0, err := l.link["a"].LinkByName("eth0")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(l.link["a"], eth0, e2eV4["a"]+"/24", 0))
	e2eMust(t, e2eAddrAdd(l.link["a"], eth0, e2eV6["a"]+"/64", unix.IFA_F_NODAD))
	// b reaches everything by its default route alone.
	eth0, err = l.link["b"].LinkByName("eth0")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(l.link["b"], eth0, e2eV4["b"]+"/32", 0))
	e2eMust(t, e2eAddrAdd(l.link["b"], eth0, e2eV6["b"]+"/128", unix.IFA_F_NODAD))
	l.inNS(t, "b", "ip", "route", "add", "default", "dev", "eth0")
	l.inNS(t, "b", "ip", "-6", "route", "add", "default", "dev", "eth0")
	// ext behind a, with the external host's address; it knows no route
	// back but to a's address on their link.
	e2eMust(t, l.link["a"].LinkAdd(&netlink.Veth{
		LinkAttrs: netlink.LinkAttrs{Name: "ext0", MTU: 1500},
		PeerName:  "eth0", PeerNamespace: netlink.NsFd(int(l.ns["ext"])),
	}))
	ext0, err := l.link["a"].LinkByName("ext0")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(l.link["a"], ext0, "198.51.100.1/24", 0))
	e2eMust(t, l.link["a"].LinkSetUp(ext0))
	extEth, err := l.link["ext"].LinkByName("eth0")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(l.link["ext"], extEth, "198.51.100.10/24", 0))
	e2eMust(t, l.link["ext"].LinkSetUp(extEth))
	extLo, err := l.link["ext"].LinkByName("lo")
	e2eMust(t, err)
	e2eMust(t, e2eAddrAdd(l.link["ext"], extLo, ulExt+"/32", 0))
	l.inNS(t, "a", "ip", "route", "add", "default", "via", "198.51.100.10", "dev", "ext0")

	l.serveDNS(t)
	l.serveSTUN(t)
	l.serveExt(t)

	l.spawn(t, "controller", l.hub, []string{
		bin, "server", "--data-dir", filepath.Join(l.dir, "ctl"),
		"--listen", e2eCtl + ":8443", "--tls-hosts", e2eCtl + "," + ulCtlName, "--metrics-listen", e2eCtl + ":" + e2eMetricsPort,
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
	e2eUntil(t, "controller ready", 15*time.Second, func() bool { return l.api("health", "GET", nil, nil) == nil })

	// b names the controller, which it resolves with the hub's DNS server.
	resolv := filepath.Join(l.dir, "b-resolv.conf")
	e2eMust(t, os.WriteFile(resolv, []byte("nameserver "+e2eCtl+"\noptions ndots:1 attempts:1 timeout:1\n"), 0o644))
	servers := map[string]string{"a": "https://" + e2eCtl + ":8443", "b": "https://" + ulCtlName + ":8443"}
	for _, n := range []string{"a", "b"} {
		key := e2eOutput(t, bin, nil, "agent", "genkey")
		pub := e2eOutput(t, bin, []string{"GRAPHNET_PRIVATE_KEY=" + key}, "agent", "key")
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
		manual := []map[string]string{{"id": e2eHex(16), "transport": "tcp", "source": "manual", "url": fmt.Sprintf("tcp://%s:%d", e2eV4[n], e2ePort)}}
		e2eMust(t, l.api("agents/"+l.ids[n], "PATCH", map[string]any{"manual_endpoints": manual, "stun_servers": []string{"udp://" + ulSTUN}}, nil))
		args := append([]string{bin, "agent", "run", "--server", servers[n], "--ca", l.ca, "--data-dir", filepath.Join(l.dir, n)}, flags[n]...)
		if n == "b" {
			// The Agent's own mount namespace, where its resolv.conf is the lab's.
			args = append([]string{"unshare", "--mount", "--propagation", "private", "sh", "-c", `mount --bind "$0" /etc/resolv.conf && exec "$@"`, resolv}, args...)
		}
		l.agents[n] = &e2eAgent{args: args, env: []string{"GRAPHNET_PRIVATE_KEY=" + key}, proc: len(l.procs)}
		l.spawn(t, n, l.ns[n], args, l.agents[n].env...)
	}
	l.waitConnected(t, "both Agents connected")

	nodes := []map[string]any{
		{"id": e2eUUID5(ulNetwork, "a"), "name": "a", "agent_id": l.ids["a"], "address": ulOverlayA,
			"advertised_subnets": []map[string]string{{"prefix": "0.0.0.0/0", "gateway_mode": "snat"}}},
		{"id": e2eUUID5(ulNetwork, "b"), "name": "b", "agent_id": l.ids["b"], "address": ulOverlayB},
	}
	edges := []map[string]any{{
		"id": e2eUUID5(ulNetwork, "ab"), "a": e2eUUID5(ulNetwork, "a"), "b": e2eUUID5(ulNetwork, "b"),
		"weight": 1, "enabled": true, "transports": []string{"tcp"}, "methods": map[string]bool{"ipv4_direct": true},
	}}
	e2eMust(t, l.api("networks", "POST", map[string]any{
		"id": ulNetwork, "name": "underlay", "cidr": "100.96.0.0/24", "mtu": 1400, "tcp_proxy": true,
		"key_exchange": "x25519-mlkem768", "cipher": "aes-128-gcm", "nodes": nodes, "edges": edges,
	}, nil))
	l.waitLink(t, "the Link a-b up")
	e2eUntil(t, "ICMP echo from b to a over the network", 10*time.Second, func() bool { return l.ping("b", ulOverlayA) })
	return l
}

// waitConnected waits until both Agents report to the controller.
func (l *underlayLab) waitConnected(t *testing.T, what string) {
	t.Helper()
	e2eUntil(t, what, 30*time.Second, func() bool {
		reports, err := l.telemetry()
		connected := 0
		for _, r := range reports {
			if r.Connected {
				connected++
			}
		}
		return err == nil && connected == 2
	})
}

// waitLink waits until both ends of the Link report it healthy.
func (l *underlayLab) waitLink(t *testing.T, what string) {
	t.Helper()
	e2eUntil(t, what, 30*time.Second, func() bool {
		reports, err := l.telemetry()
		if err != nil {
			return false
		}
		ends := 0
		for _, r := range reports {
			for _, link := range r.Links {
				if link.NetworkID == ulNetwork && link.Active && link.Healthy {
					ends++
				}
			}
		}
		return ends == 2
	})
}

// serveDNS answers, on the hub, A queries for the controller's name.
func (l *underlayLab) serveDNS(t *testing.T) {
	var conn net.PacketConn
	e2eMust(t, e2eInNS(l.hub, func() (err error) {
		conn, err = net.ListenPacket("udp4", e2eCtl+":53")
		return err
	}))
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			var parser dnsmessage.Parser
			header, err := parser.Start(buffer[:n])
			if err != nil {
				continue
			}
			question, err := parser.Question()
			if err != nil {
				continue
			}
			if from.(*net.UDPAddr).IP.String() == e2eV4["b"] {
				l.mu.Lock()
				l.dnsFromB = append(l.dnsFromB, time.Now())
				l.mu.Unlock()
			}
			builder := dnsmessage.NewBuilder(nil, dnsmessage.Header{ID: header.ID, Response: true, Authoritative: true})
			_ = builder.StartQuestions()
			_ = builder.Question(question)
			_ = builder.StartAnswers()
			if question.Type == dnsmessage.TypeA && strings.EqualFold(question.Name.String(), ulCtlName+".") {
				_ = builder.AResource(dnsmessage.ResourceHeader{Name: question.Name, Class: dnsmessage.ClassINET, TTL: 1},
					dnsmessage.AResource{A: netip.MustParseAddr(e2eCtl).As4()})
			}
			if raw, err := builder.Finish(); err == nil {
				_, _ = conn.WriteTo(raw, from)
			}
		}
	}()
}

// serveSTUN answers, on the hub, binding requests with the address they
// came from, or for b with mappedB once set.
func (l *underlayLab) serveSTUN(t *testing.T) {
	var conn net.PacketConn
	e2eMust(t, e2eInNS(l.hub, func() (err error) {
		conn, err = net.ListenPacket("udp4", ulSTUN)
		return err
	}))
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			if n < 20 || binary.BigEndian.Uint16(buffer[0:2]) != 0x0001 || binary.BigEndian.Uint32(buffer[4:8]) != 0x2112a442 {
				continue
			}
			source := from.(*net.UDPAddr).AddrPort()
			mapped := source.Addr().Unmap()
			if mapped.String() == e2eV4["b"] {
				l.mu.Lock()
				l.stunFromB = append(l.stunFromB, time.Now())
				if l.mappedB.IsValid() {
					mapped = l.mappedB
				}
				l.mu.Unlock()
			}
			response := make([]byte, 32)
			binary.BigEndian.PutUint16(response[0:2], 0x0101)
			binary.BigEndian.PutUint16(response[2:4], 12)
			copy(response[4:20], buffer[4:20])
			binary.BigEndian.PutUint16(response[20:22], 0x0020)
			binary.BigEndian.PutUint16(response[22:24], 8)
			response[25] = 1
			binary.BigEndian.PutUint16(response[26:28], source.Port()^0x2112)
			ip := mapped.As4()
			binary.BigEndian.PutUint32(response[28:32], binary.BigEndian.Uint32(ip[:])^0x2112a442)
			_, _ = conn.WriteTo(response, from)
		}
	}()
}

// serveExt accepts TCP on the external host and notes whom from.
func (l *underlayLab) serveExt(t *testing.T) {
	var listener net.Listener
	e2eMust(t, e2eInNS(l.ns["ext"], func() (err error) {
		listener, err = net.Listen("tcp4", net.JoinHostPort(ulExt, strconv.Itoa(ulExtPort)))
		return err
	}))
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			select {
			case l.extPeers <- conn.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap():
			default:
			}
			go func() { _, _ = io.Copy(conn, conn); conn.Close() }()
		}
	}()
}

// dialExt connects from node n to the external host.
func (l *underlayLab) dialExt(t *testing.T, n string) net.Conn {
	t.Helper()
	var conn net.Conn
	e2eMust(t, e2eInNS(l.ns[n], func() (err error) {
		conn, err = (&net.Dialer{Timeout: 5 * time.Second}).Dial("tcp4", net.JoinHostPort(ulExt, strconv.Itoa(ulExtPort)))
		return err
	}))
	t.Cleanup(func() { conn.Close() })
	if _, err := conn.Write([]byte("graphnet")); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 8)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != "graphnet" {
		t.Fatalf("echo from the external host: %q, %v", reply, err)
	}
	return conn
}

// routeIntoTUN routes node n's default route into its GraphNet interface,
// for every socket without the mark, with the README's rules.
func (l *underlayLab) routeIntoTUN(t *testing.T, n string) (undo func()) {
	t.Helper()
	address := map[string]string{"a": ulOverlayA, "b": ulOverlayB}[n]
	_, tun, err := l.tunOf(n, address)
	e2eMust(t, err)
	// The README's commands, and the same with ip -6 for IPv6.
	readme := [][]string{
		{"route", "add", "default", "dev", tun, "table", ulTable},
		{"rule", "add", "not", "fwmark", ulMark, "table", ulTable},
		{"rule", "add", "table", "main", "suppress_prefixlength", "0"},
	}
	for _, family := range [][]string{{"ip"}, {"ip", "-6"}} {
		for _, command := range readme {
			l.inNS(t, n, append(slices.Clone(family), command...)...)
		}
	}
	return sync.OnceFunc(func() {
		for _, family := range [][]string{{"ip"}, {"ip", "-6"}} {
			l.inNS(t, n, append(slices.Clone(family), "rule", "del", "table", "main", "suppress_prefixlength", "0")...)
			l.inNS(t, n, append(slices.Clone(family), "rule", "del", "not", "fwmark", ulMark, "table", ulTable)...)
			l.inNS(t, n, append(slices.Clone(family), "route", "flush", "table", ulTable)...)
		}
	})
}

// agentPID is the process ID of node n's Agent.
func (l *underlayLab) agentPID(n string) int {
	return l.procs[l.agents[n].proc].Process.Pid
}

// agentSockets lists, with ss, the TCP and UDP sockets of node n's Agent.
func (l *underlayLab) agentSockets(t *testing.T, n string) []string {
	t.Helper()
	var sockets []string
	owner := fmt.Sprintf("pid=%d,", l.agentPID(n))
	for _, line := range strings.Split(l.inNS(t, n, "ss", "-tuanpe"), "\n") {
		if strings.Contains(line, owner) {
			sockets = append(sockets, strings.Join(strings.Fields(line), " "))
		}
	}
	return sockets
}

// cpu is the CPU time node n's Agent used so far.
func (l *underlayLab) cpu(t *testing.T, n string) time.Duration {
	t.Helper()
	raw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", l.agentPID(n)))
	e2eMust(t, err)
	fields := strings.Fields(string(raw[strings.LastIndexByte(string(raw), ')')+2:]))
	user, _ := strconv.ParseUint(fields[11], 10, 64)
	system, _ := strconv.ParseUint(fields[12], 10, 64)
	// USER_HZ is 100 on Linux.
	return time.Duration(user+system) * 10 * time.Millisecond
}

// tunPackets counts the packets the host routed into node n's GraphNet
// interface, which its Agent read.
func (l *underlayLab) tunPackets(t *testing.T, n string) uint64 {
	t.Helper()
	address := map[string]string{"a": ulOverlayA, "b": ulOverlayB}[n]
	_, name, err := l.tunOf(n, address)
	e2eMust(t, err)
	link, err := l.link[n].LinkByName(name)
	e2eMust(t, err)
	return link.Attrs().Statistics.TxPackets
}

// loopDrops reads node n's count of looping packets for reason.
func (l *underlayLab) loopDrops(t *testing.T, n, reason string) uint64 {
	t.Helper()
	return l.counter(t, n, model.LoopCounter(ulNetwork, reason))
}

// loopEvents lists the routing loop events of node n the controller has.
func (l *underlayLab) loopEvents(t *testing.T, n string) []model.AgentEvent {
	t.Helper()
	var statuses []model.AgentStatus
	e2eMust(t, l.api("telemetry", "GET", nil, &statuses))
	var events []model.AgentEvent
	for _, status := range statuses {
		if string(status.AgentID) != l.ids[n] {
			continue
		}
		for _, e := range status.Events {
			if e.Kind == model.EventRoutingLoop {
				events = append(events, e)
			}
		}
	}
	return events
}

func (l *underlayLab) since(times *[]time.Time, after time.Time) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	count := 0
	for _, at := range *times {
		if at.After(after) {
			count++
		}
	}
	return count
}

// With --fwmark, every socket of the Agents carries the mark, so b's rules
// send only its users' traffic into its GraphNet interface: b reaches the
// external host through a, while its Link, controller connection, STUN and,
// after a restart, the DNS lookup of the controller go out of eth0.
func TestUnderlayMarkKeepsAgentTrafficOutOfTUN(t *testing.T) {
	l := newUnderlayLab(t, map[string][]string{"a": {"--fwmark", ulMark}, "b": {"--fwmark", ulMark}})
	l.routeIntoTUN(t, "b")
	// Unmarked packets to the hub, where the controller, the DNS and the STUN
	// server are, go into a dummy interface, which outlives b's GraphNet
	// interface and its route: only marked sockets reach the hub, and the
	// dummy counts every unmarked packet. With a route through it, loose
	// reverse path filtering still accepts the hub's answers.
	for _, command := range [][]string{
		{"ip", "link", "add", ulLeak, "type", "dummy"},
		{"ip", "link", "set", ulLeak, "addrgenmode", "none"},
		{"ip", "link", "set", ulLeak, "up"},
		{"ip", "route", "add", e2eCtl + "/32", "dev", ulLeak, "table", ulTable},
	} {
		l.inNS(t, "b", command...)
	}
	ruled := time.Now()
	l.mu.Lock()
	l.mappedB = netip.MustParseAddr(ulMappedB)
	l.mu.Unlock()
	_, tun, err := l.tunOf("b", ulOverlayB)
	e2eMust(t, err)
	for _, check := range []struct{ route, want string }{
		{l.inNS(t, "b", "ip", "route", "get", ulExt), "dev " + tun},
		{l.inNS(t, "b", "ip", "route", "get", e2eV4["a"]), "dev " + tun},
		{l.inNS(t, "b", "ip", "route", "get", e2eV4["a"], "mark", ulMark), "dev eth0"},
		{l.inNS(t, "b", "ip", "-6", "route", "get", e2eV6["a"]), "dev " + tun},
		{l.inNS(t, "b", "ip", "-6", "route", "get", e2eV6["a"], "mark", ulMark), "dev eth0"},
		{l.inNS(t, "b", "ip", "route", "get", e2eCtl, "mark", ulMark), "dev eth0"},
	} {
		if !strings.Contains(check.route, check.want) {
			t.Fatalf("the host's rules route %q, want %s", check.route, check.want)
		}
	}

	// b's traffic to the external host goes through a, which SNATs it.
	conn := l.dialExt(t, "b")
	select {
	case peer := <-l.extPeers:
		if peer.String() != "198.51.100.1" {
			t.Fatalf("the external host saw b's connection from %s, not from a", peer)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the external host saw no connection")
	}
	e2eUntil(t, "ICMP echo from b to the external host", 10*time.Second, func() bool { return l.ping("b", ulExt) })

	// The Link and the controller connection stay up, and STUN answers b.
	time.Sleep(ulWindow)
	l.waitConnected(t, "both Agents still connected")
	l.waitLink(t, "the Link a-b still up")
	e2eUntil(t, "a STUN request from b after its rules", 30*time.Second, func() bool { return l.since(&l.stunFromB, ruled) > 0 })
	e2eUntil(t, "b's STUN-observed endpoint at the controller", 30*time.Second, func() bool {
		var state struct {
			Agents []struct {
				ID        string           `json:"id"`
				Endpoints []model.Endpoint `json:"endpoints"`
			} `json:"agents"`
		}
		if l.api("state", "GET", nil, &state) != nil {
			return false
		}
		for _, a := range state.Agents {
			for _, e := range a.Endpoints {
				if a.ID == l.ids["b"] && e.Source == model.Observed && strings.Contains(e.URL, ulMappedB+":") {
					return true
				}
			}
		}
		return false
	})

	// Every TCP and UDP socket of both Agents has the mark, a's connection
	// to the external host for b included.
	for _, n := range []string{"a", "b"} {
		sockets := l.agentSockets(t, n)
		if len(sockets) < 3 {
			t.Fatalf("%s's Agent has %d sockets: %q", n, len(sockets), sockets)
		}
		exitConnection := false
		for _, socket := range sockets {
			if !strings.Contains(socket, "fwmark:"+ulMark) {
				t.Errorf("%s's socket without the mark: %s", n, socket)
			}
			exitConnection = exitConnection || strings.Contains(socket, ulExt+":"+strconv.Itoa(ulExtPort))
		}
		if n == "a" && !exitConnection {
			t.Errorf("a's connection to the external host is missing: %q", sockets)
		}
		t.Logf("%s's Agent sockets:\n%s", n, strings.Join(sockets, "\n"))
	}
	conn.Close()
	for _, reason := range []string{model.LoopOwnExit, model.LoopAgentTraffic} {
		if n := l.loopDrops(t, "b", reason); n != 0 {
			t.Errorf("b dropped %d packets as %s", n, reason)
		}
	}

	// Restarted, b looks the controller up again in DNS, from a marked
	// socket, the only one with a route to the DNS server, and reconnects.
	restarted := time.Now()
	l.restart(t, "b")
	e2eUntil(t, "b's DNS query for the controller after its restart", 30*time.Second, func() bool { return l.since(&l.dnsFromB, restarted) > 0 })
	e2eUntil(t, "b reconnected after its restart", 30*time.Second, func() bool {
		var statuses []model.AgentStatus
		if l.api("telemetry", "GET", nil, &statuses) != nil {
			return false
		}
		for _, status := range statuses {
			if string(status.AgentID) == l.ids["b"] && status.Connected && status.ReportedAt.After(restarted) {
				return true
			}
		}
		return false
	})
	l.waitLink(t, "the Link a-b up after b's restart")
	// The interface went away with the old process, and the kernel deleted
	// the route of table 51820 through it; the rules stay. The host adds the
	// route again for the new interface.
	_, tun, err = l.tunOf("b", ulOverlayB)
	e2eMust(t, err)
	for _, family := range [][]string{{"ip"}, {"ip", "-6"}} {
		if routes := l.inNS(t, "b", append(slices.Clone(family), "route", "show", "table", ulTable)...); strings.Contains(routes, "default") {
			t.Errorf("%s: table %s kept the route through the interface after b's restart: %s", strings.Join(family, " "), ulTable, routes)
		}
		l.inNS(t, "b", append(slices.Clone(family), "route", "add", "default", "dev", tun, "table", ulTable)...)
	}
	e2eUntil(t, "ICMP echo from b to the external host after b's restart", 10*time.Second, func() bool { return l.ping("b", ulExt) })
	for _, socket := range l.agentSockets(t, "b") {
		if !strings.Contains(socket, "fwmark:"+ulMark) {
			t.Errorf("b's socket without the mark after its restart: %s", socket)
		}
	}
	leak, err := l.link["b"].LinkByName(ulLeak)
	e2eMust(t, err)
	if n := leak.Attrs().Statistics.TxPackets; n != 0 {
		t.Errorf("b sent %d unmarked packets to the hub", n)
	}
}

// The user traffic the probes send from b: from source ports in
// ulUserPorts, to other ports of the addresses b's Agent itself sends to
// underneath, a's (its Link peer) and the hub's (its controller and STUN
// server), and to the same ports from other source ports.
const (
	ulUserPorts = "30000-31999"
	ulUserTCP   = 30000
	ulUserUDP   = 31900
	// ulProbing is how long the probes run: several of the Agent's STUN
	// rounds, 20 s apart, and many refreshes of whatever it keeps.
	ulProbing = 60 * time.Second
)

// serveEcho echoes TCP and UDP on address in ns.
func serveEcho(t *testing.T, ns netns.NsHandle, address string) {
	t.Helper()
	var listener net.Listener
	var packet net.PacketConn
	e2eMust(t, e2eInNS(ns, func() (err error) {
		if listener, err = net.Listen("tcp4", address); err != nil {
			return err
		}
		packet, err = net.ListenPacket("udp4", address)
		return err
	}))
	t.Cleanup(func() { listener.Close(); packet.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(conn, conn); conn.Close() }()
		}
	}()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := packet.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = packet.WriteTo(buf[:n], from)
		}
	}()
}

// ulProbeResult counts the probes of one target.
type ulProbeResult struct {
	sent, failed int
	errors       []string
	// refused is, for an ICMP echo target, the replies its kernel failed
	// to allocate while the probes ran (Icmp OutErrors). Linux sends every
	// ICMP message of a CPU, in every network namespace of the host, from
	// one socket of that CPU, whose 2 × 64 KiB send buffer anything else on
	// the host may hold full: then each echo answered on that CPU fails with
	// EAGAIN, before any packet leaves. Measured on this host: one CPU's
	// socket stayed full, so that ping on lo in an empty namespace pinned to
	// that CPU lost 100 of 100 and on the others none. Such an echo is lost
	// by the host, not by GraphNet.
	refused uint64
}

// icmpOutErrors reads the ICMP messages the kernel of ns failed to send.
func icmpOutErrors(t *testing.T, ns netns.NsHandle) uint64 {
	t.Helper()
	var raw []byte
	e2eMust(t, e2eInNS(ns, func() (err error) {
		raw, err = os.ReadFile("/proc/thread-self/net/snmp")
		return err
	}))
	var names []string
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "Icmp:" {
			continue
		}
		if names == nil {
			names = fields
			continue
		}
		for i, name := range names {
			if name == "OutErrors" && i < len(fields) {
				n, err := strconv.ParseUint(fields[i], 10, 64)
				e2eMust(t, err)
				return n
			}
		}
	}
	t.Fatal("no Icmp OutErrors in /proc/net/snmp")
	return 0
}

// probeUserTraffic sends from node n, for d, every 200 ms to each target:
// a TCP echo on port 22 of a and of the hub, a TCP connection to the
// controller's port 8443 and to a's Link port, a UDP echo on a's port 7, a
// STUN binding request to the hub's STUN server, and an ICMP echo to a and
// to the hub. Each probe tries once, within two seconds.
func (l *underlayLab) probeUserTraffic(t *testing.T, n string, d time.Duration) map[string]*ulProbeResult {
	t.Helper()
	type target struct {
		name  string
		probe func(attempt int) error
	}
	tcp := func(index int, address string, echo bool) func(int) error {
		return func(attempt int) error {
			var conn net.Conn
			err := e2eInNS(l.ns[n], func() (err error) {
				d := net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{Port: ulUserTCP + index*400 + attempt%400}, Control: e2eSockopts(false)}
				conn, err = d.Dial("tcp4", address)
				return err
			})
			if err != nil {
				return err
			}
			defer conn.Close()
			if !echo {
				return nil
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			want := []byte(fmt.Sprintf("probe %d", attempt))
			if _, err := conn.Write(want); err != nil {
				return err
			}
			got := make([]byte, len(want))
			if _, err := io.ReadFull(conn, got); err != nil {
				return err
			}
			if string(got) != string(want) {
				return fmt.Errorf("echo %q, sent %q", got, want)
			}
			return nil
		}
	}
	udp := func(index int, address string, stun bool) func(int) error {
		var conn *net.UDPConn
		e2eMust(t, e2eInNS(l.ns[n], func() (err error) {
			conn, err = net.ListenUDP("udp4", &net.UDPAddr{Port: ulUserUDP + index})
			return err
		}))
		t.Cleanup(func() { conn.Close() })
		remote := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(address))
		return func(attempt int) error {
			request := []byte(fmt.Sprintf("probe %d", attempt))
			if stun {
				request = make([]byte, 20)
				binary.BigEndian.PutUint16(request[0:2], 0x0001)
				binary.BigEndian.PutUint32(request[4:8], 0x2112a442)
				binary.BigEndian.PutUint64(request[8:16], uint64(attempt))
			}
			if _, err := conn.WriteToUDP(request, remote); err != nil {
				return err
			}
			_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 1500)
			for {
				size, _, err := conn.ReadFromUDP(buf)
				if err != nil {
					return err
				}
				if stun && size >= 20 && binary.BigEndian.Uint16(buf[0:2]) == 0x0101 && string(buf[8:20]) == string(request[8:20]) {
					return nil
				}
				if !stun && string(buf[:size]) == string(request) {
					return nil
				}
			}
		}
	}
	icmp := func(address string) func(int) error {
		return func(int) error {
			if !l.ping(n, address) {
				return fmt.Errorf("no echo reply from %s", address)
			}
			return nil
		}
	}
	targets := []target{
		{"tcp a:22 echo", tcp(0, e2eV4["a"]+":22", true)},
		{"tcp hub:22 echo", tcp(1, e2eCtl+":22", true)},
		{"tcp controller:8443", tcp(2, e2eCtl+":8443", false)},
		{fmt.Sprintf("tcp a:%d (Link port)", e2ePort), tcp(3, fmt.Sprintf("%s:%d", e2eV4["a"], e2ePort), false)},
		{"udp a:7 echo", udp(0, e2eV4["a"]+":7", false)},
		{"udp STUN " + ulSTUN, udp(1, ulSTUN, true)},
		{"icmp a", icmp(e2eV4["a"])},
		{"icmp hub", icmp(e2eCtl)},
	}
	responders := map[string]netns.NsHandle{"icmp a": l.ns["a"], "icmp hub": l.hub}
	refusedBefore := map[string]uint64{}
	for name, ns := range responders {
		refusedBefore[name] = icmpOutErrors(t, ns)
	}
	results := map[string]*ulProbeResult{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for _, target := range targets {
		result := &ulProbeResult{}
		results[target.name] = result
		wg.Add(1)
		go func() {
			defer wg.Done()
			ticker := time.NewTicker(200 * time.Millisecond)
			defer ticker.Stop()
			for attempt := 0; time.Now().Before(end); attempt++ {
				err := target.probe(attempt)
				mu.Lock()
				result.sent++
				if err != nil {
					result.failed++
					if len(result.errors) < 5 {
						result.errors = append(result.errors, time.Now().Format("15:04:05.000")+" "+err.Error())
					}
				}
				mu.Unlock()
				<-ticker.C
			}
		}()
	}
	wg.Wait()
	for name, ns := range responders {
		results[name].refused = icmpOutErrors(t, ns) - refusedBefore[name]
	}
	return results
}

// checkProbes fails the test for any probe of results that failed, but for
// ICMP echoes its responder's kernel could not answer (see refused).
func checkProbes(t *testing.T, results map[string]*ulProbeResult) {
	t.Helper()
	names := slices.Sorted(maps.Keys(results))
	for _, name := range names {
		r := results[name]
		t.Logf("%-28s sent %4d failed %d (replies the responder's kernel could not send: %d) %v", name, r.sent, r.failed, r.refused, r.errors)
		if r.sent < int(ulProbing/time.Second) || uint64(r.failed) > r.refused {
			t.Errorf("%s: %d of %d probes failed, %d of them unanswered by the responder's kernel: %v", name, r.failed, r.sent, r.refused, r.errors)
		}
	}
}

// countInto counts, in node n, the packets its host sends into its GraphNet
// interface that match each nft expression of matches.
func (l *underlayLab) countInto(t *testing.T, n string, matches map[string]string) (read func() map[string]uint64) {
	t.Helper()
	_, tun, err := l.tunOf(n, map[string]string{"a": ulOverlayA, "b": ulOverlayB}[n])
	e2eMust(t, err)
	l.inNS(t, n, "nft", "add", "table", "inet", "gnprobe")
	l.inNS(t, n, "nft", "add chain inet gnprobe out { type filter hook output priority 0; }")
	for name, match := range matches {
		l.inNS(t, n, "nft", fmt.Sprintf("add rule inet gnprobe out oifname %q %s counter comment %q", tun, match, name))
	}
	t.Cleanup(func() {
		_ = e2eInNS(l.ns[n], func() error { return exec.Command("nft", "delete", "table", "inet", "gnprobe").Run() })
	})
	return func() map[string]uint64 {
		counts := map[string]uint64{}
		for _, line := range strings.Split(l.inNS(t, n, "nft", "list", "chain", "inet", "gnprobe", "out"), "\n") {
			fields := strings.Fields(line)
			for i := range fields {
				if fields[i] == "packets" && i+1 < len(fields) {
					for name := range matches {
						if strings.Contains(line, `comment "`+name+`"`) {
							counts[name], _ = strconv.ParseUint(fields[i+1], 10, 64)
						}
					}
				}
			}
		}
		return counts
	}
}

// noLoopDrops fails the test for any packet a or b dropped as a loop, and
// any routing loop event of b.
func (l *underlayLab) noLoopDrops(t *testing.T) {
	t.Helper()
	for _, n := range []string{"a", "b"} {
		for _, reason := range []string{model.LoopOwnExit, model.LoopAgentTraffic} {
			if dropped := l.loopDrops(t, n, reason); dropped != 0 {
				t.Errorf("%s dropped %d packets as %s", n, dropped, reason)
			}
		}
	}
	if events := l.loopEvents(t, "b"); len(events) != 0 {
		t.Errorf("routing loop events of b: %+v", events)
	}
}

// Without --fwmark or --bind-interface no packet is checked as a loop: b's
// rules send user traffic, from source ports of its own, into its GraphNet
// interface, to a, its Link peer, and to the hub, its controller and STUN
// server, on other ports and on the very ports its Agent uses; and they send
// the Agent's own STUN requests there too. For a minute every probe is
// answered, and nothing is counted as a loop.
func TestUnderlayNoLoopGuardWithoutMark(t *testing.T) {
	l := newUnderlayLab(t, map[string][]string{"a": {"--fwmark", ulMark}})
	serveEcho(t, l.ns["a"], e2eV4["a"]+":22")
	serveEcho(t, l.ns["a"], e2eV4["a"]+":7")
	serveEcho(t, l.hub, e2eCtl+":22")
	_, tun, err := l.tunOf("b", ulOverlayB)
	e2eMust(t, err)
	l.inNS(t, "b", "ip", "route", "add", "default", "dev", tun, "table", ulTable)
	for _, rule := range [][]string{
		{"sport", ulUserPorts},
		{"ipproto", "icmp"},
		{"ipproto", "udp", "dport", strconv.Itoa(3478)},
	} {
		l.inNS(t, "b", append(append([]string{"ip", "rule", "add"}, rule...), "table", ulTable)...)
	}
	for _, check := range []struct{ route, want string }{
		{l.inNS(t, "b", "ip", "route", "get", e2eV4["a"], "ipproto", "tcp", "sport", "30000", "dport", "22"), "dev " + tun},
		{l.inNS(t, "b", "ip", "route", "get", e2eV4["a"], "ipproto", "tcp", "dport", strconv.Itoa(e2ePort)), "dev eth0"},
		{l.inNS(t, "b", "ip", "route", "get", e2eCtl, "ipproto", "udp", "sport", strconv.Itoa(e2ePort), "dport", "3478"), "dev " + tun},
	} {
		if !strings.Contains(check.route, check.want) {
			t.Fatalf("the host's rules route %q, want %s", check.route, check.want)
		}
	}
	read := l.countInto(t, "b", map[string]string{
		"user":       "meta l4proto { tcp, udp } th sport " + ulUserPorts,
		"agent stun": fmt.Sprintf("udp sport %d udp dport 3478", e2ePort),
	})
	results := l.probeUserTraffic(t, "b", ulProbing)
	counts := read()
	t.Logf("packets into b's interface: %v", counts)
	checkProbes(t, results)
	if counts["user"] == 0 {
		t.Error("no user packet went into b's interface")
	}
	if counts["agent stun"] == 0 {
		t.Error("none of the Agent's STUN requests went into b's interface")
	}
	l.noLoopDrops(t)
	l.waitConnected(t, "both Agents connected")
	l.waitLink(t, "the Link a-b up")
}

// With --fwmark and the README's rules, all of b's user traffic goes into
// its GraphNet interface, to the addresses and ports its Agent uses too, from
// other source ports: for a minute every probe is answered, and nothing is
// counted as a loop.
func TestUnderlayLoopGuardKeepsUserTraffic(t *testing.T) {
	l := newUnderlayLab(t, map[string][]string{"a": {"--fwmark", ulMark}, "b": {"--fwmark", ulMark}})
	serveEcho(t, l.ns["a"], e2eV4["a"]+":22")
	serveEcho(t, l.ns["a"], e2eV4["a"]+":7")
	serveEcho(t, l.hub, e2eCtl+":22")
	l.routeIntoTUN(t, "b")
	read := l.countInto(t, "b", map[string]string{
		"user":  "meta l4proto { tcp, udp } th sport " + ulUserPorts,
		"agent": "meta mark " + ulMark,
	})
	results := l.probeUserTraffic(t, "b", ulProbing)
	counts := read()
	t.Logf("packets into b's interface: %v", counts)
	checkProbes(t, results)
	if counts["user"] == 0 {
		t.Error("no user packet went into b's interface")
	}
	if counts["agent"] != 0 {
		t.Errorf("%d of the Agent's marked packets went into b's interface", counts["agent"])
	}
	l.noLoopDrops(t)
	l.waitConnected(t, "both Agents connected")
	l.waitLink(t, "the Link a-b up")
}

// With --fwmark, a rule that sends the marked packets too into b's GraphNet
// interface routes the Agent's own traffic there. The Agent drops it as its
// own traffic, once each: the interface takes a bounded number of packets
// and the Agent little CPU, and one event says what happened.
func TestUnderlayLoopGuardDropsAgentTraffic(t *testing.T) {
	l := newUnderlayLab(t, map[string][]string{"a": {"--fwmark", ulMark}, "b": {"--fwmark", ulMark}})
	_, tun, err := l.tunOf("b", ulOverlayB)
	e2eMust(t, err)
	packets, cpu := l.tunPackets(t, "b"), l.cpu(t, "b")
	for _, family := range [][]string{{"ip"}, {"ip", "-6"}} {
		l.inNS(t, "b", append(slices.Clone(family), "route", "add", "default", "dev", tun, "table", ulTable)...)
		l.inNS(t, "b", append(slices.Clone(family), "rule", "add", "fwmark", ulMark, "table", ulTable)...)
	}
	time.Sleep(ulWindow)
	for _, family := range [][]string{{"ip"}, {"ip", "-6"}} {
		l.inNS(t, "b", append(slices.Clone(family), "rule", "del", "fwmark", ulMark, "table", ulTable)...)
		l.inNS(t, "b", append(slices.Clone(family), "route", "flush", "table", ulTable)...)
	}
	packets, cpu = l.tunPackets(t, "b")-packets, l.cpu(t, "b")-cpu
	t.Logf("in %s with its own traffic routed into the interface, b read %d packets from it and used %s of CPU", ulWindow, packets, cpu)
	if packets > 600 || cpu > 600*time.Millisecond {
		t.Errorf("packet storm: %d packets into the interface, %s of CPU in %s", packets, cpu, ulWindow)
	}
	l.waitConnected(t, "b reconnected after its rules were removed")
	e2eUntil(t, "b's count of its own traffic in the interface", 30*time.Second, func() bool {
		return l.loopDrops(t, "b", model.LoopAgentTraffic) > 0
	})
	dropped := l.loopDrops(t, "b", model.LoopAgentTraffic)
	if dropped > packets {
		t.Errorf("%d drops counted for %d packets read", dropped, packets)
	}
	if n := l.loopDrops(t, "b", model.LoopOwnExit); n != 0 {
		t.Errorf("%d packets counted as b's own exit", n)
	}
	events := l.loopEvents(t, "b")
	if len(events) != 1 || events[0].NetworkID != ulNetwork || !strings.Contains(events[0].Reason, "Agent's own traffic") {
		t.Fatalf("routing loop events of b: %+v", events)
	}
	e2eUntil(t, "the controller's metric of b's looping packets", 30*time.Second, func() bool {
		value, ok := l.metric(t, "graphnet_agent_loop_dropped_packets_total", map[string]string{"agent_id": l.ids["b"], "network_id": ulNetwork, "reason": model.LoopAgentTraffic})
		return ok && value > 0
	})
	l.waitLink(t, "the Link a-b up again")
}

// a, the exit for 0.0.0.0/0, routing its default route into its own
// interface, with --fwmark: what it is the exit for is ordinary routing, not
// a loop, so it delivers it as usual and counts no packet as a loop.
func TestUnderlayLoopGuardDeliversOwnExit(t *testing.T) {
	l := newUnderlayLab(t, map[string][]string{"a": {"--fwmark", ulMark}, "b": {"--fwmark", ulMark}})
	l.routeIntoTUN(t, "a")
	if route := l.inNS(t, "a", "ip", "route", "get", "192.0.2.77"); !strings.Contains(route, "dev gn") {
		t.Fatalf("a's rules route %q", route)
	}
	_, tun, err := l.tunOf("a", ulOverlayA)
	e2eMust(t, err)
	// Into the interface the Agent reads, out of it the Agent delivers.
	stats := func() (in, out uint64) {
		link, err := l.link["a"].LinkByName(tun)
		e2eMust(t, err)
		return link.Attrs().Statistics.TxPackets, link.Attrs().Statistics.RxPackets
	}
	in, out := stats()
	const sent = 50
	e2eMust(t, e2eInNS(l.ns["a"], func() error {
		conn, err := net.Dial("udp4", "192.0.2.77:9")
		if err != nil {
			return err
		}
		defer conn.Close()
		for range sent {
			if _, err := conn.Write([]byte("loop")); err != nil {
				return err
			}
		}
		return nil
	}))
	time.Sleep(2 * time.Second)
	inNow, outNow := stats()
	t.Logf("a read %d packets from its interface and delivered %d into it for %d sent", inNow-in, outNow-out, sent)
	if outNow-out < sent {
		t.Errorf("a delivered %d packets of the %d it is the exit for", outNow-out, sent)
	}
	// Past the Agent's idle report interval, 10 s: the controller has its counts
	// after the packets.
	time.Sleep(12 * time.Second)
	for _, reason := range []string{model.LoopOwnExit, model.LoopAgentTraffic} {
		if n := l.loopDrops(t, "a", reason); n != 0 {
			t.Errorf("a dropped %d packets as %s", n, reason)
		}
	}
	if events := l.loopEvents(t, "a"); len(events) != 0 {
		t.Errorf("routing loop events of a: %+v", events)
	}
}

// a, the exit, with --fwmark, its host routing its marked packets to the
// external host into its own interface: the connection a's Agent opens there
// for b is its own traffic from the first SYN on, which it drops. It does
// not take the SYN as a new connection to proxy, and so does not open one
// connection inside another.
func TestUnderlayLoopGuardDropsFirstSYN(t *testing.T) {
	l := newUnderlayLab(t, map[string][]string{"a": {"--fwmark", ulMark}, "b": {"--fwmark", ulMark}})
	l.routeIntoTUN(t, "b")
	_, tun, err := l.tunOf("a", ulOverlayA)
	e2eMust(t, err)
	for _, command := range [][]string{
		{"ip", "route", "add", ulExt + "/32", "dev", tun, "table", ulTable},
		{"ip", "rule", "add", "fwmark", ulMark, "table", ulTable},
	} {
		l.inNS(t, "a", command...)
	}
	if route := l.inNS(t, "a", "ip", "route", "get", ulExt, "mark", ulMark); !strings.Contains(route, "dev "+tun) {
		t.Fatalf("a's rules route its marked packets %q", route)
	}
	for len(l.extPeers) > 0 {
		<-l.extPeers
	}
	packets := l.tunPackets(t, "a")
	dialed := make(chan error, 1)
	go func() {
		dialed <- e2eInNS(l.ns["b"], func() error {
			conn, err := (&net.Dialer{Timeout: ulWindow}).Dial("tcp4", net.JoinHostPort(ulExt, strconv.Itoa(ulExtPort)))
			if err == nil {
				_, err = conn.Write([]byte("graphnet"))
				conn.Close()
			}
			return err
		})
	}()
	// a's Agent's connections to the external host, at most, while b tries.
	most := 0
	deadline := time.Now().Add(ulWindow)
	for time.Now().Before(deadline) {
		count := 0
		for _, socket := range l.agentSockets(t, "a") {
			if strings.HasPrefix(socket, "tcp") && strings.Contains(socket, ulExt+":"+strconv.Itoa(ulExtPort)) {
				count++
			}
		}
		most = max(most, count)
		time.Sleep(100 * time.Millisecond)
	}
	<-dialed
	packets = l.tunPackets(t, "a") - packets
	t.Logf("a read %d packets from its interface; at most %d of its connections to the external host at once", packets, most)
	if most > 1 {
		t.Errorf("a opened %d connections to the external host at once: the SYN of one became another", most)
	}
	select {
	case peer := <-l.extPeers:
		t.Errorf("the external host took a connection from %s through a's interface", peer)
	default:
	}
	e2eUntil(t, "a's count of its own traffic in the interface", 30*time.Second, func() bool {
		return l.loopDrops(t, "a", model.LoopAgentTraffic) > 0
	})
	if dropped := l.loopDrops(t, "a", model.LoopAgentTraffic); dropped > packets {
		t.Errorf("%d drops counted for %d packets read", dropped, packets)
	}
}

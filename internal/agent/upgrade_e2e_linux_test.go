package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

// The upgrade E2E runs released binaries next to this build: the
// controller and three Agents installed as system services, each Agent in
// its own network namespace, as an operator upgrades them.
//
// GRAPHNET_UPGRADE_E2E_RELEASES is a directory with the released binaries,
// graphnet-<version>-linux-<arch>; GRAPHNET_UPGRADE_E2E_FROM lists the
// versions to upgrade from, newest first (default v0.2.13,v0.2.12). The
// controller rolls back to the newest. GRAPHNET_UPGRADE_E2E_AGENTS lists
// further Agent binaries this build's controller must take as they are.
const (
	upgradeReleasesEnv = "GRAPHNET_UPGRADE_E2E_RELEASES"
	upgradeFromEnv     = "GRAPHNET_UPGRADE_E2E_FROM"
	upgradeAgentsEnv   = "GRAPHNET_UPGRADE_E2E_AGENTS"
	// upgradeHold is how long every control connection must stay up: two
	// full reports of an idle Agent, which a controller that refuses them
	// would answer by closing it.
	upgradeHold = 25 * time.Second
)

// upgradeStatus is what the controller says of an Agent.
type upgradeStatus struct {
	AgentID         string    `json:"agent_id"`
	Connected       bool      `json:"connected"`
	ReportedAt      time.Time `json:"reported_at"`
	ReportEpoch     string    `json:"report_epoch"`
	Version         string    `json:"version"`
	AppliedRevision uint64    `json:"applied_revision"`
	ConfigError     string    `json:"config_error"`
	Telemetry       *struct {
		Events map[string]uint64 `json:"events"`
	} `json:"telemetry"`
	Update *struct {
		Managed bool   `json:"managed"`
		Phase   string `json:"phase"`
		Version string `json:"version"`
		Error   string `json:"error"`
	} `json:"update"`
}

// upgradeLab is an e2eLab whose Agents are system services, each in a
// named network namespace, and whose controller is replaced in place.
type upgradeLab struct {
	*e2eLab
	t        *testing.T
	netns    map[string]string // node -> named network namespace
	units    map[string]string // node -> Agent service name
	exe      map[string]string // node -> the Agent service's executable
	ctl      int               // the controller's index in procs
	ctlStart time.Time
	ctlLog   string
	newBin   string
	newVer   string
	// rounds counts the configurations check has made.
	rounds int
}

func upgradeReleases(t *testing.T) (dir string, from []string) {
	dir = os.Getenv(upgradeReleasesEnv)
	if dir == "" {
		t.Skipf("%s names no directory of released binaries", upgradeReleasesEnv)
	}
	if testing.Short() {
		t.Skip("real upgrade end-to-end test")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the upgrade E2E needs root, for network namespaces, TUN devices and system services")
	}
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Fatal("the upgrade E2E installs its Agents as systemd services; systemd is not running")
	}
	from = strings.Split(os.Getenv(upgradeFromEnv), ",")
	if from[0] == "" {
		from = []string{"v0.2.13", "v0.2.12"}
	}
	for _, v := range from {
		if _, err := os.Stat(upgradeRelease(dir, v)); err != nil {
			t.Fatalf("released binary of %s: %v", v, err)
		}
	}
	return dir, from
}

func upgradeRelease(dir, version string) string {
	return filepath.Join(dir, "graphnet-"+version+"-linux-"+runtime.GOARCH)
}

// upgradeVersion is the release after from: its next patch version, with
// build metadata that marks this build.
func upgradeVersion(t *testing.T, from string) string {
	parts := strings.Split(strings.TrimPrefix(from, "v"), ".")
	patch, err := strconv.Atoi(parts[len(parts)-1])
	if len(parts) != 3 || err != nil {
		t.Fatalf("version %q is not vX.Y.Z", from)
	}
	return fmt.Sprintf("v%s.%s.%d+e2e", parts[0], parts[1], patch+1)
}

// upgradeBuild builds this source as release version does: static, with
// the version in the binary.
func upgradeBuild(t *testing.T, out, version string) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	e2eMust(t, err)
	goBin, err := exec.LookPath("go")
	if err != nil {
		goBin = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(goBin, "build", "-trimpath", "-ldflags", "-X main.version="+version, "-o", out, "./cmd/graphnet")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, output)
	}
	if got := e2eOutput(t, out, nil, "version"); got != "GraphNet "+version {
		t.Fatalf("built binary says %q", got)
	}
	return out
}

// Released controllers and Agents are upgraded to this build as an
// operator does: the controller first, under Agents of the release, then
// each Agent by the controller's own update, one at a time; every step
// keeps each control connection up, delivers and applies configuration,
// takes telemetry and carries traffic, also between Agents of different
// versions. The controller then rolls back to the newest release under
// Agents of this build.
func TestUpgradeE2E(t *testing.T) {
	dir, from := upgradeReleases(t)
	version := upgradeVersion(t, from[0])
	bin := upgradeBuild(t, filepath.Join(t.TempDir(), "graphnet"), version)
	for i, old := range from {
		t.Run("from "+old, func(t *testing.T) {
			oldBin := upgradeRelease(dir, old)
			l := newUpgradeLab(t, oldBin, map[string]string{"a": oldBin, "b": oldBin, "c": oldBin}, bin, version)
			versions := map[string]string{"a": old, "b": old, "c": old}
			l.check(t, old+" controller and Agents", versions, false)

			l.replaceController(t, bin, true)
			l.check(t, "this build's controller, "+old+" Agents", versions, true)

			for _, n := range e2eNodes {
				l.update(t, n)
				versions[n] = version
				l.check(t, fmt.Sprintf("this build's controller, Agents %v", versions), versions, true)
			}

			if i == 0 {
				l.replaceController(t, oldBin, false)
				l.check(t, old+" controller rolled back to, this build's Agents", versions, false)
			}
		})
	}
}

// This build's controller takes Agents of other releases as they are.
func TestUpgradeE2EOtherAgents(t *testing.T) {
	dir, from := upgradeReleases(t)
	agents := strings.Split(os.Getenv(upgradeAgentsEnv), ",")
	if agents[0] == "" {
		t.Skipf("%s names no other Agent binaries", upgradeAgentsEnv)
	}
	_ = dir
	version := upgradeVersion(t, from[0])
	bin := upgradeBuild(t, filepath.Join(t.TempDir(), "graphnet"), version)
	for _, agent := range agents {
		t.Run(filepath.Base(agent), func(t *testing.T) {
			v := strings.TrimPrefix(e2eOutput(t, agent, nil, "version"), "GraphNet ")
			l := newUpgradeLab(t, bin, map[string]string{"a": agent, "b": agent, "c": agent}, bin, version)
			l.check(t, "this build's controller, "+v+" Agents", map[string]string{"a": v, "b": v, "c": v}, true)
		})
	}
}

func newUpgradeLab(t *testing.T, ctlBin string, agentBins map[string]string, newBin, newVersion string) *upgradeLab {
	t.Helper()
	l := &upgradeLab{
		e2eLab: &e2eLab{
			dir: e2eTmpfs(t), token: e2eHex(32), bins: map[string]string{"ctl": ctlBin},
			ns: map[string]netns.NsHandle{}, link: map[string]*netlink.Handle{}, ids: map[string]string{},
			agents: map[string]*e2eAgent{},
		},
		t: t, netns: map[string]string{}, units: map[string]string{}, exe: map[string]string{},
		newBin: newBin, newVer: newVersion,
	}
	// Cleanups run last-in first-out: diagnostics, then the services and
	// the controller, then the namespaces.
	t.Cleanup(l.deleteNamespaces)
	t.Cleanup(l.closeNamespaces)
	t.Cleanup(l.stopAll)
	t.Cleanup(l.uninstall)
	t.Cleanup(func() {
		if t.Failed() {
			l.diagnoseUpgrade(t)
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
	run := e2eHex(3)
	for _, n := range e2eNodes {
		// systemd places a service in a namespace by its path.
		name := "gnup-" + run + "-" + n
		ns, err := upgradeNamedNS(name)
		e2eMust(t, err)
		l.netns[n], l.ns[n] = name, ns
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
		e2eMust(t, nh.LinkSetUp(eth0))
		e2eMust(t, e2eAddrAdd(nh, eth0, e2eV4[n]+"/24", 0))
	}
	// a and c reach each other only through b.
	for n, peer := range map[string]string{"a": "c", "c": "a"} {
		_, dst, err := net.ParseCIDR(e2eV4[peer] + "/32")
		e2eMust(t, err)
		e2eMust(t, l.link[n].RouteAdd(&netlink.Route{Dst: dst, Type: unix.RTN_BLACKHOLE}))
	}

	l.startController(t, ctlBin, false)
	// Agent services find the controller by the endpoints it publishes.
	var state struct {
		Servers []struct {
			ID string `json:"id"`
		} `json:"servers"`
	}
	e2eMust(t, l.api("state", "GET", nil, &state))
	if len(state.Servers) != 1 {
		t.Fatalf("the controller has %d servers, want 1", len(state.Servers))
	}
	e2eMust(t, l.api("servers/"+state.Servers[0].ID, "PATCH", map[string]any{"manual_endpoints": []map[string]string{
		{"id": e2eHex(16), "transport": "tcp", "url": "tcp://" + e2eCtl + ":8443", "source": "manual"},
	}}, nil))
	for _, n := range e2eNodes {
		l.installAgent(t, n, agentBins[n])
	}
	return l
}

// upgradeNamedNS creates network namespace name, as ip netns add does.
func upgradeNamedNS(name string) (netns.NsHandle, error) {
	type result struct {
		ns  netns.NsHandle
		err error
	}
	done := make(chan result, 1)
	go func() {
		// The thread stays in the new namespace and ends with the goroutine.
		runtime.LockOSThread()
		ns, err := netns.NewNamed(name)
		done <- result{ns, err}
	}()
	r := <-done
	return r.ns, r.err
}

func (l *upgradeLab) deleteNamespaces() {
	for _, name := range l.netns {
		_ = netns.DeleteNamed(name)
	}
}

// startController starts bin as the lab's controller on its data. With
// assets, it serves this build as the Agent release it updates to.
func (l *upgradeLab) startController(t *testing.T, bin string, assets bool) {
	t.Helper()
	dir := filepath.Join(l.dir, "ctl-run-"+e2eHex(3))
	e2eMust(t, os.MkdirAll(dir, 0o700))
	if assets {
		asset := filepath.Join(dir, "assets", "agent", l.newVer, "linux-"+runtime.GOARCH)
		e2eMust(t, os.MkdirAll(filepath.Dir(asset), 0o700))
		e2eMust(t, copyFile(l.newBin, asset))
	}
	l.ctlLog = filepath.Join(l.dir, "controller-"+filepath.Base(dir)+".log")
	log, err := os.Create(l.ctlLog)
	e2eMust(t, err)
	defer log.Close()
	cmd := exec.Command(bin, "server", "--data-dir", filepath.Join(l.dir, "ctl"), "--listen", e2eCtl+":8443", "--tls-hosts", e2eCtl)
	cmd.Dir, cmd.Stdout, cmd.Stderr = dir, log, log
	cmd.Env = append(os.Environ(), "GRAPHNET_ADMIN_PASSWORD=upgrade-e2e-password", "GRAPHNET_API_TOKEN="+l.token)
	l.ctlStart = time.Now()
	e2eMust(t, e2eInNS(l.hub, cmd.Start))
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	l.ctl = len(l.procs)
	l.procs = append(l.procs, cmd)
	l.exited = append(l.exited, exited)

	l.ca = filepath.Join(l.dir, "ctl", "ca.pem")
	pool := x509.NewCertPool()
	e2eUntil(t, "controller CA", 15*time.Second, func() bool {
		raw, err := os.ReadFile(l.ca)
		return err == nil && pool.AppendCertsFromPEM(raw)
	})
	l.client = &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool},
		DialContext: func(ctx context.Context, network, addr string) (conn net.Conn, err error) {
			err = e2eInNS(l.hub, func() (err error) {
				conn, err = (&net.Dialer{}).DialContext(ctx, network, addr)
				return err
			})
			return conn, err
		},
	}}
	e2eUntil(t, "controller ready", 30*time.Second, func() bool { return l.api("health", "GET", nil, nil) == nil })
	// A restarted controller answers its health check before its Raft node
	// is elected leader again; until then it refuses writes.
	e2eUntil(t, "controller accepts configuration writes", 30*time.Second, func() bool {
		var state struct {
			Servers []struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"servers"`
		}
		if l.api("state", "GET", nil, &state) != nil || len(state.Servers) != 1 {
			return false
		}
		return l.api("servers/"+state.Servers[0].ID, "PATCH", map[string]any{"name": state.Servers[0].Name}, nil) == nil
	})
	t.Logf("controller %s accepts writes %s after it started", e2eOutput(t, bin, nil, "version"), time.Since(l.ctlStart).Round(time.Millisecond))
}

// replaceController stops the controller and starts bin on its data.
func (l *upgradeLab) replaceController(t *testing.T, bin string, assets bool) {
	t.Helper()
	p := l.procs[l.ctl]
	_ = p.Process.Signal(syscall.SIGTERM)
	select {
	case <-l.exited[l.ctl]:
	case <-time.After(30 * time.Second):
		t.Fatal("the controller did not stop")
	}
	l.startController(t, bin, assets)
}

// installAgent registers node n, enrolls it with bin as an operator does,
// and installs and starts it as a system service in n's namespace.
func (l *upgradeLab) installAgent(t *testing.T, n, bin string) {
	t.Helper()
	exe := filepath.Join(l.dir, n+"-bin", "graphnet")
	data := filepath.Join(l.dir, n+"-data")
	e2eMust(t, os.MkdirAll(filepath.Dir(exe), 0o700))
	e2eMust(t, os.MkdirAll(data, 0o700))
	e2eMust(t, copyFile(bin, exe))
	l.exe[n] = exe
	key := e2eOutput(t, exe, nil, "agent", "genkey")
	pub := e2eOutput(t, exe, []string{"GRAPHNET_PRIVATE_KEY=" + key}, "agent", "key")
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
	for _, transport := range []string{"tcp", "udp"} {
		manual = append(manual, map[string]string{"id": e2eHex(16), "transport": transport, "source": "manual", "url": fmt.Sprintf("%s://%s:%d", transport, e2eV4[n], e2ePort)})
	}
	e2eMust(t, l.api("agents/"+l.ids[n], "PATCH", map[string]any{"manual_endpoints": manual}, nil))

	// The first run enrolls the data directory; the service then needs no
	// more than it.
	enroll := exec.Command(exe, "agent", "run", "--server", "https://"+e2eCtl+":8443", "--ca", l.ca, "--data-dir", data)
	log, err := os.Create(filepath.Join(l.dir, n+"-enroll.log"))
	e2eMust(t, err)
	enroll.Stdout, enroll.Stderr = log, log
	enroll.Env = append(os.Environ(), "GRAPHNET_PRIVATE_KEY="+key)
	e2eMust(t, e2eInNS(l.ns[n], enroll.Start))
	exited := make(chan struct{})
	go func() { _ = enroll.Wait(); close(exited); log.Close() }()
	e2eUntil(t, n+" enrolled", 30*time.Second, func() bool {
		s, ok := l.status(t)[n]
		return ok && s.Connected
	})
	_ = enroll.Process.Signal(syscall.SIGTERM)
	select {
	case <-exited:
	case <-time.After(30 * time.Second):
		_ = enroll.Process.Kill()
		<-exited
	}

	unit := "graphnet-e2e-" + l.netns[n]
	l.units[n] = unit
	install := exec.Command(exe, "agent", "service", "install", "--service-name", unit, "--data-dir", data)
	install.Env = append(os.Environ(), "GRAPHNET_PRIVATE_KEY="+key)
	if out, err := install.CombinedOutput(); err != nil {
		t.Fatalf("install %s: %v\n%s", unit, err, out)
	}
	dropIn := filepath.Join("/etc/systemd/system", unit+".service.d")
	e2eMust(t, os.MkdirAll(dropIn, 0o755))
	e2eMust(t, os.WriteFile(filepath.Join(dropIn, "netns.conf"), []byte("[Service]\nNetworkNamespacePath=/run/netns/"+l.netns[n]+"\n"), 0o644))
	upgradeSystemctl(t, "daemon-reload")
	if out, err := exec.Command(exe, "agent", "service", "start", "--service-name", unit).CombinedOutput(); err != nil {
		t.Fatalf("start %s: %v\n%s", unit, err, out)
	}
	e2eUntil(t, n+" connected as a service", 30*time.Second, func() bool {
		s, ok := l.status(t)[n]
		return ok && s.Connected && s.Update != nil && s.Update.Managed
	})
}

func upgradeSystemctl(t *testing.T, args ...string) {
	t.Helper()
	if out, err := exec.Command("systemctl", args...).CombinedOutput(); err != nil {
		t.Fatalf("systemctl %v: %v\n%s", args, err, out)
	}
}

// uninstall removes the lab's Agent services and any update helper of
// theirs left behind.
func (l *upgradeLab) uninstall() {
	for n, unit := range l.units {
		_ = exec.Command("systemctl", "stop", unit).Run()
		_ = exec.Command(l.exe[n], "agent", "service", "uninstall", "--service-name", unit).Run()
		_ = os.RemoveAll(filepath.Join("/etc/systemd/system", unit+".service.d"))
		_ = os.Remove(filepath.Join("/etc/systemd/system", unit+".service"))
	}
	helpers, _ := filepath.Glob("/etc/systemd/system/graphnet-update-*.service")
	for _, path := range helpers {
		if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), l.dir) {
			unit := filepath.Base(path)
			_ = exec.Command("systemctl", "stop", unit).Run()
			_ = exec.Command("systemctl", "disable", unit).Run()
			_ = os.Remove(path)
		}
	}
	_ = exec.Command("systemctl", "daemon-reload").Run()
}

func (l *upgradeLab) diagnoseUpgrade(t *testing.T) {
	l.diagnose(t)
	if raw, err := os.ReadFile(l.ctlLog); err == nil {
		t.Logf("controller log:\n%s", lastLines(string(raw), 30))
	}
	for _, n := range e2eNodes {
		if unit := l.units[n]; unit != "" {
			out, _ := exec.Command("journalctl", "-u", unit, "--no-pager", "-n", "30", "-o", "cat").CombinedOutput()
			t.Logf("journal of %s's Agent:\n%s", n, out)
		}
	}
	if statuses, err := l.statusErr(); err == nil {
		for n, s := range statuses {
			t.Logf("controller's status of %s: %+v update=%+v", n, s, s.Update)
		}
	}
}

func lastLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

func (l *upgradeLab) statusErr() (map[string]upgradeStatus, error) {
	var reports []upgradeStatus
	if err := l.api("telemetry", "GET", nil, &reports); err != nil {
		return nil, err
	}
	out := map[string]upgradeStatus{}
	for _, r := range reports {
		for n, id := range l.ids {
			if r.AgentID == id {
				out[n] = r
			}
		}
	}
	return out, nil
}

// status is what the controller says of each node's Agent; none on error.
func (l *upgradeLab) status(*testing.T) map[string]upgradeStatus {
	out, err := l.statusErr()
	if err != nil {
		return nil
	}
	return out
}

// check asserts that every Agent runs its version in versions and is
// connected, has a full report taken since the controller started, with
// event counters, and applies a new configuration that carries traffic
// from a to c through b; and that no control connection ends for
// upgradeHold. With newController, the controller logged no telemetry it
// dropped and no connection it closed.
func (l *upgradeLab) check(t *testing.T, phase string, versions map[string]string, newController bool) {
	t.Helper()
	t.Logf("checking: %s", phase)
	e2eUntil(t, phase+": every Agent connected at its version, with a full report and event counters", 60*time.Second, func() bool {
		statuses := l.status(t)
		for _, n := range e2eNodes {
			s, ok := statuses[n]
			if !ok || !s.Connected || s.Version != versions[n] || !s.ReportedAt.After(l.ctlStart) || s.Telemetry == nil || len(s.Telemetry.Events) == 0 || s.ConfigError != "" {
				return false
			}
		}
		return true
	})
	// A new revision, by the MTU, which each Agent applies to its device.
	l.rounds++
	mtu := 1400 - 20*(l.rounds%2)
	l.configure(t, e2eCase{transport: "tcp", mtu: mtu})
	held := l.status(t)
	time.Sleep(upgradeHold)
	now := l.status(t)
	for _, n := range e2eNodes {
		if before, after := held[n], now[n]; !after.Connected || after.ReportEpoch != before.ReportEpoch || !after.ReportedAt.After(before.ReportedAt) {
			t.Fatalf("%s: %s's control connection did not hold for %s: before %+v, after %+v", phase, n, upgradeHold, before, after)
		}
	}
	e2eUntil(t, phase+": ICMP echo from a to c across both hops", 8*time.Second, func() bool { return l.ping("a", e2eOver["c"]) })
	if newController {
		raw, err := os.ReadFile(l.ctlLog)
		e2eMust(t, err)
		for _, bad := range []string{"dropped part of an Agent's telemetry", "level=WARN msg=\"closed an Agent's control connection\""} {
			if strings.Contains(string(raw), bad) {
				t.Fatalf("%s: the controller logged %q:\n%s", phase, bad, lastLines(string(raw), 30))
			}
		}
	}
}

// update has the controller update node n's Agent to this build, and waits
// until it runs.
func (l *upgradeLab) update(t *testing.T, n string) {
	t.Helper()
	var latest struct {
		Version string `json:"version"`
	}
	e2eMust(t, l.api("updates/latest?os=linux&arch="+runtime.GOARCH, "GET", nil, &latest))
	if latest.Version != l.newVer {
		t.Fatalf("the controller offers %q, want %q", latest.Version, l.newVer)
	}
	e2eMust(t, l.api("agents/"+l.ids[n]+"/update", "POST", map[string]string{"source": "server", "version": l.newVer}, nil))
	e2eUntil(t, n+" updated by the controller to "+l.newVer, 3*time.Minute, func() bool {
		s, ok := l.status(t)[n]
		if ok && s.Update != nil && s.Update.Phase == "failed" {
			t.Fatalf("%s's update failed: %s", n, s.Update.Error)
		}
		return ok && s.Connected && s.Version == l.newVer
	})
	if v := e2eOutput(t, l.exe[n], nil, "version"); v != "GraphNet "+l.newVer {
		t.Fatalf("%s's service executable says %q after its update", n, v)
	}
}

func copyFile(from, to string) error {
	raw, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, raw, 0o755)
}

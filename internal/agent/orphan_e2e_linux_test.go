//go:build linux

package agent

import (
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/vishvananda/netlink"
)

// TestOrphanE2E runs production Agents a-b-c in network namespaces and
// checks when an egress lets a connection go that lost its chain: at once on
// its ingress's word that the session ended, else one path loss lifetime (five
// Link timeouts) after the path was lost, and not for a shorter outage.
func TestOrphanE2E(t *testing.T) {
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
	tcp := func(failover uint32, disabled ...string) e2eCase {
		return e2eCase{transport: "tcp", mtu: 1400, proxy: true, failover: failover, disabled: disabled}
	}

	// E1: the ingress ends the session while no path reaches the egress;
	// once one does, the egress asks for a chain and is told.
	t.Run("ingress answers", func(t *testing.T) {
		const failover = 12000 // a 30 s lifetime, which the answer must beat
		lab.configure(t, tcp(failover))
		client, server := lab.session(t, 5301)
		lab.configure(t, tcp(failover, "bc"))
		time.Sleep(2 * time.Second) // both ends lose the chain
		client.SetLinger(0)
		client.Close() // the ingress ends the session; its reset reaches nobody
		time.Sleep(time.Second)
		before := lab.counter(t, "c", "session_gone")
		lab.configure(t, tcp(failover))
		took := released(t, server, 2*model.PathLossLifetime(failover*time.Millisecond))
		t.Logf("the egress let the connection go %v after the path came back", took)
		if took > 5*time.Second {
			t.Errorf("the egress let the connection go %v after the path came back, want within 5s", took)
		}
		e2eUntil(t, "the egress to count the answer", 30*time.Second, func() bool {
			return lab.counter(t, "c", "session_gone") > before
		})
	})

	// E2: the ingress's Agent is killed and starts again with nothing; the
	// relay sees its upstream Edge go, and the egress waits one lifetime.
	t.Run("ingress restarts", func(t *testing.T) {
		const failover = 2000
		lifetime := model.PathLossLifetime(failover * time.Millisecond)
		lab.configure(t, tcp(failover))
		_, server := lab.session(t, 5302)
		before := lab.counter(t, "c", "session_gone")
		lab.restart(t, "a")
		took := released(t, server, 4*lifetime)
		t.Logf("the egress let the connection go %v after the ingress's Agent was killed; lifetime %v", took, lifetime)
		if took < lifetime-time.Second || took > lifetime+3*time.Second {
			t.Errorf("the egress let the connection go %v after the ingress's Agent was killed, want about %v", took, lifetime)
		}
		lab.configure(t, tcp(failover)) // a is back
		if after := lab.counter(t, "c", "session_gone"); after != before {
			t.Errorf("session_gone went from %d to %d with no ingress to answer", before, after)
		}
	})

	// E3, E4: c's only Link goes silent. The egress lets the connection go one
	// lifetime after its Edge lost the path, and the lifetime follows the
	// Network's failover time.
	for _, failover := range []uint32{2000, 4000} {
		t.Run(fmt.Sprintf("egress path silent, failover %dms", failover), func(t *testing.T) {
			lifetime := model.PathLossLifetime(time.Duration(failover) * time.Millisecond)
			lab.configure(t, tcp(failover))
			_, server := lab.session(t, 5303+int(failover/1000))
			restore := lab.blackhole(t, "c")
			took := released(t, server, 6*lifetime)
			restore()
			t.Logf("the egress let the connection go %v after its path went silent; lifetime %v", took, lifetime)
			// An accepted Link fails its timeout, half the failover time,
			// and one of the dialer's heartbeats, a sixth, after the last
			// one it heard, which may be a heartbeat before the silence: five
			// sixths of the failover time. The Edge looks at its Links every
			// 250 ms, when the wait starts and when it ends; a second covers
			// those and the rest.
			if limit := lifetime + 5*time.Duration(failover)*time.Millisecond/6 + time.Second; took > limit {
				t.Errorf("the egress let the connection go %v after its path went silent, want within %v; c's Link events:\n%s", took, limit, lab.logLines("c", "link "))
			}
		})
	}

	// E5: an outage shorter than the lifetime loses nothing.
	t.Run("short outage", func(t *testing.T) {
		const failover = 2000
		lifetime := model.PathLossLifetime(failover * time.Millisecond)
		lab.configure(t, tcp(failover))
		client, server := lab.session(t, 5310)
		payload := make([]byte, 16<<20)
		rand.Read(payload)
		received := make(chan []byte, 1)
		go func() {
			raw, _ := io.ReadAll(server)
			received <- raw
		}()
		written := make(chan error, 1)
		go func() {
			_, err := client.Write(payload)
			if err == nil {
				err = client.CloseWrite()
			}
			written <- err
		}()
		time.Sleep(200 * time.Millisecond)
		restore := lab.blackhole(t, "c")
		time.Sleep(lifetime / 2)
		restore()
		if err := <-written; err != nil {
			t.Fatalf("writing across a short outage: %v", err)
		}
		select {
		case raw := <-received:
			if !bytes.Equal(raw, payload) {
				t.Fatalf("received %d bytes across a short outage, want the %d sent unchanged", len(raw), len(payload))
			}
		case <-time.After(4 * lifetime):
			t.Fatal("the bytes sent across a short outage did not all arrive")
		}
	})
}

// session opens a connection from a to a service on c through the
// Network's overlay addresses and returns its two ends once a byte crossed
// each way.
func (l *e2eLab) session(t *testing.T, port int, control ...func(network, address string, c syscall.RawConn) error) (*net.TCPConn, net.Conn) {
	t.Helper()
	target := net.JoinHostPort(e2eOver["c"], fmt.Sprint(port))
	var listener net.Listener
	e2eMust(t, e2eInNS(l.ns["c"], func() (err error) {
		listener, err = net.Listen("tcp4", target)
		return err
	}))
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	var client net.Conn
	e2eMust(t, e2eInNS(l.ns["a"], func() (err error) {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		if len(control) > 0 {
			dialer.Control = control[0]
		}
		client, err = dialer.Dial("tcp4", target)
		return err
	}))
	t.Cleanup(func() { client.Close() })
	var server net.Conn
	select {
	case server = <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("the service accepted no connection")
	}
	t.Cleanup(func() { server.Close() })
	one := make([]byte, 1)
	e2eMust(t, func() error { _, err := client.Write([]byte("x")); return err }())
	e2eMust(t, func() error { _, err := io.ReadFull(server, one); return err }())
	e2eMust(t, func() error { _, err := server.Write([]byte("y")); return err }())
	e2eMust(t, func() error { _, err := io.ReadFull(client, one); return err }())
	return client.(*net.TCPConn), server
}

// restart kills a node's Agent without a word and starts it again.
func (l *e2eLab) restart(t *testing.T, n string) {
	t.Helper()
	agent := l.agents[n]
	cmd := l.procs[agent.proc]
	_ = cmd.Process.Signal(syscall.SIGKILL)
	<-l.exited[agent.proc]
	agent.proc = len(l.procs)
	l.spawn(t, n+"-restarted", l.ns[n], agent.args, agent.env...)
}

// blackhole makes a node's network drop everything it sends, without a
// word to anyone, until the returned function, which the test's end also
// calls, restores it.
func (l *e2eLab) blackhole(t *testing.T, n string) func() {
	t.Helper()
	eth0, err := l.link[n].LinkByName("eth0")
	e2eMust(t, err)
	qdisc := netlink.NewNetem(netlink.QdiscAttrs{LinkIndex: eth0.Attrs().Index, Handle: netlink.MakeHandle(1, 0), Parent: netlink.HANDLE_ROOT},
		netlink.NetemQdiscAttrs{Loss: 100})
	e2eMust(t, l.link[n].QdiscAdd(qdisc))
	restore := sync.OnceFunc(func() { e2eMust(t, l.link[n].QdiscDel(qdisc)) })
	t.Cleanup(restore)
	return restore
}

// logLines returns the lines of a node's Agent logs that contain sub.
func (l *e2eLab) logLines(n, sub string) string {
	var out []string
	for _, name := range []string{n, n + "-restarted"} {
		raw, err := os.ReadFile(filepath.Join(l.dir, name+".log"))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, sub) {
				out = append(out, line)
			}
		}
	}
	return strings.Join(out, "\n")
}

// counter reads a node's Agent counter from the controller's telemetry.
func (l *e2eLab) counter(t *testing.T, n, name string) uint64 {
	t.Helper()
	reports, err := l.telemetry()
	e2eMust(t, err)
	for _, r := range reports {
		if r.AgentID == l.ids[n] {
			return r.Counters[name]
		}
	}
	t.Fatalf("no telemetry from %s", n)
	return 0
}

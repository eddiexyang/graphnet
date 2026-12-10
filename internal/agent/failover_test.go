package agent

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/routing"
)

// nextHopToC is Agent A's next hop toward C.
func nextHopToC(agent *DataPlane, state model.State) model.ID {
	next, _, err := agent.state.Load().router.NextHop(state.Networks[0].ID, state.Networks[0].Nodes[2].Address)
	if err != nil {
		return ""
	}
	return next
}

// failover stops B, which carries A's traffic to C, without a word to its
// peers, and returns how long A takes to route to C through D instead.
func failover(t *testing.T, detection uint32, limit time.Duration) (time.Duration, bool) {
	t.Helper()
	agents, _, state := graphAgents(t, model.UDP, streamOptions{}, 4, 4, func(s *model.State) {
		s.Networks[0].FailoverTime = detection
	})
	b, d := state.Networks[0].Nodes[1].ID, state.Networks[0].Nodes[3].ID
	ab := state.Networks[0].Edges[0].ID
	bc := state.Networks[0].Edges[1].ID
	// The initial compiled route can point at B before link-state has heard
	// from the endpoints. Inject the failure only after the path converges.
	waitFor(t, 10*time.Second, "a converged route to C through B", func() bool {
		if nextHopToC(agents[0], state) != b {
			return false
		}
		view := agents[0].LinkState()
		if len(view.Networks) != 1 {
			return false
		}
		var abUp, bcUp bool
		for _, edge := range view.Networks[0].Edges {
			if edge.ReportA == "up" && edge.ReportB == "up" {
				abUp = abUp || edge.ID == ab
				bcUp = bcUp || edge.ID == bc
			}
		}
		return abUp && bcUp
	})
	start := time.Now()
	agents[1].Close()
	for time.Since(start) < limit {
		if nextHopToC(agents[0], state) == d {
			return time.Since(start), true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return time.Since(start), false
}

// A Network's failover time bounds how long traffic keeps going to a silent
// neighbor: it is rerouted within that time.
func TestFailoverTimeTime(t *testing.T) {
	elapsed, moved := failover(t, 1000, 3*time.Second)
	t.Logf("1 s: rerouted after %v", elapsed.Round(time.Millisecond))
	if !moved || elapsed > time.Second {
		t.Fatalf("1 s: rerouted %v after %v", moved, elapsed)
	}
	elapsed, moved = failover(t, 0, 10*time.Second)
	t.Logf("default: rerouted after %v", elapsed.Round(time.Millisecond))
	// The default 3 s Link timeout counts from the last confirmed heartbeat,
	// up to one 1 s heartbeat before the neighbor went silent.
	if !moved || elapsed < 2*time.Second || elapsed > 6*time.Second {
		t.Fatalf("default: rerouted %v after %v", moved, elapsed)
	}
	if elapsed, moved = failover(t, 60_000, 3*time.Second); moved {
		t.Fatalf("60 s: rerouted after %v", elapsed)
	}
}

// countingRelay forwards UDP to target and counts the bytes in both
// directions, so a test sees everything two Agents exchange.
type countingRelay struct {
	listener *net.UDPConn
	target   *net.UDPAddr
	bytes    atomic.Uint64
	mu       sync.Mutex
	upstream map[string]*net.UDPConn
}

func newCountingRelay(t *testing.T, target int) *countingRelay {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	r := &countingRelay{listener: listener, target: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: target}, upstream: map[string]*net.UDPConn{}}
	t.Cleanup(func() {
		listener.Close()
		r.mu.Lock()
		defer r.mu.Unlock()
		for _, conn := range r.upstream {
			conn.Close()
		}
	})
	go func() {
		buf := make([]byte, 65536)
		for {
			n, from, err := listener.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.bytes.Add(uint64(n))
			r.mu.Lock()
			conn := r.upstream[from.String()]
			if conn == nil {
				if conn, err = net.DialUDP("udp4", nil, r.target); err != nil {
					r.mu.Unlock()
					continue
				}
				r.upstream[from.String()] = conn
				go func() {
					back := make([]byte, 65536)
					for {
						n, err := conn.Read(back)
						if errors.Is(err, net.ErrClosed) {
							return
						}
						if err != nil {
							// A datagram sent before the target listened draws an
							// ICMP refusal; keep relaying its later answers.
							continue
						}
						r.bytes.Add(uint64(n))
						listener.WriteToUDP(back[:n], from)
					}
				}()
			}
			r.mu.Unlock()
			conn.Write(buf[:n])
		}
	}()
	return r
}

func (r *countingRelay) port() int { return r.listener.LocalAddr().(*net.UDPAddr).Port }

// idleBytes measures what two idle Agents on one UDP Edge exchange per second.
// Only B dials, through a relay in front of A, so the Edge has one Link.
func idleBytes(t *testing.T, detection uint32) float64 {
	t.Helper()
	var relays []*countingRelay
	agents, _, _ := graphAgents(t, model.UDP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Networks[0].FailoverTime = detection
		// A dials B through the relay. B, never an embedded client, accepts
		// on its configured port.
		relay := newCountingRelay(t, int(s.Agents[1].ListenPort))
		relays = append(relays, relay)
		s.Agents[1].Endpoints[0].URL = fmt.Sprintf("udp://127.0.0.1:%d", relay.port())
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	waitFor(t, 10*time.Second, "a healthy Link", func() bool {
		for _, l := range agents[0].Report() {
			if l.Healthy {
				return true
			}
		}
		return false
	})
	time.Sleep(3 * time.Second) // let Link setup and selection finish
	var before uint64
	for _, r := range relays {
		before += r.bytes.Load()
	}
	const window = 10 * time.Second
	time.Sleep(window)
	var after uint64
	for _, r := range relays {
		after += r.bytes.Load()
	}
	return float64(after-before) / window.Seconds()
}

// Heartbeats every third of the detection time; the test reports the bytes
// an idle Edge carries in UDP payloads.
func TestFailoverTimeHeartbeatBytes(t *testing.T) {
	// Each measurement runs in its own subtest, so its Agents are gone
	// before the next one starts.
	var fast, slow float64
	t.Run("1s", func(t *testing.T) { fast = idleBytes(t, 1000) })
	t.Run("default", func(t *testing.T) { slow = idleBytes(t, 0) })
	if t.Failed() {
		return
	}
	t.Logf("idle UDP payload bytes per second on one Edge: 1 s %.0f, default %.0f", fast, slow)
	if fast <= slow {
		t.Fatalf("a shorter detection time did not send more heartbeats: %.0f <= %.0f", fast, slow)
	}
}

// An acceptor allows three of the dialer's heartbeats, so Agents whose
// Networks have different detection times keep their Links up. A has no
// endpoint, so its only Link is A's, at the default detection time, to B with
// 1 s. B, never an embedded client, accepts on its configured port.
func TestFailoverTimeMixedSettings(t *testing.T) {
	agents, _, state := graphAgents(t, model.UDP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	fast := state
	fast.Revision++
	fast.Networks = append([]model.Network(nil), state.Networks...)
	fast.Networks[0].FailoverTime = 1000
	snapshot, err := routing.Compile(fast, fast.Agents[1].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := agents[1].Apply(context.Background(), snapshot); err != nil {
		t.Fatal(err)
	}
	edgeUp := func(agent *DataPlane) bool {
		for _, l := range agent.Report() {
			if l.Healthy {
				return true
			}
		}
		return false
	}
	waitFor(t, 10*time.Second, "healthy Links both ways", func() bool { return edgeUp(agents[0]) && edgeUp(agents[1]) })
	// Duplicate Links may be retired; the Edge itself must never go down.
	for deadline := time.Now().Add(8 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		for i, agent := range agents {
			if !edgeUp(agent) {
				t.Fatalf("agent %d: the Edge went down", i)
			}
		}
	}
}

// A new failover time applies to the live Links: they stay up, whichever
// Agent hears of it first, so no session they carry is cut.
func TestFailoverTimeChangeKeepsLinks(t *testing.T) {
	agents, _, state := graphAgents(t, model.UDP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Networks[0].FailoverTime = 1000
	})
	active := func(agent *DataPlane) string {
		for _, l := range agent.Report() {
			if l.Healthy && l.Active {
				return l.LinkID
			}
		}
		return ""
	}
	waitFor(t, 10*time.Second, "active Links both ways", func() bool { return active(agents[0]) != "" && active(agents[1]) != "" })
	// Duplicate Links are retired early on; let that settle first.
	time.Sleep(3 * time.Second)
	want := []string{active(agents[0]), active(agents[1])}
	hold := func(step string, d time.Duration) {
		t.Helper()
		for deadline := time.Now().Add(d); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			for i, agent := range agents {
				if got := active(agent); got != want[i] {
					t.Fatalf("%s: agent %d: active Link %q, want %q", step, i, got, want[i])
				}
			}
		}
	}
	revision := state.Revision
	apply := func(i int, detection uint32) {
		t.Helper()
		next := state
		revision++
		next.Revision = revision
		next.Networks = append([]model.Network(nil), state.Networks...)
		next.Networks[0].FailoverTime = detection
		snapshot, err := routing.Compile(next, next.Agents[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := agents[i].Apply(context.Background(), snapshot); err != nil {
			t.Fatal(err)
		}
	}
	hold("before", time.Second)
	for _, detection := range []uint32{model.MaxFailoverTime, 1000} {
		for _, i := range []int{0, 1} {
			apply(i, detection)
			hold(fmt.Sprintf("%d ms on agent %d", detection, i), 3*time.Second)
		}
	}
}

// Drop counts are totals since the Agent started: a new configuration, which
// replaces the router, keeps them.
func TestDropCountsSurviveConfiguration(t *testing.T) {
	agents, _, state := graphAgents(t, model.UDP, streamOptions{}, 2, 1)
	a := agents[0]
	peer := state.Networks[0].Nodes[1].ID
	malformed := packetbuf.Get(3)
	a.receiveBatch(context.Background(), peer, []*packetbuf.Buffer{malformed})
	before := a.Counters()["peer_packets_dropped_other"]
	if before == 0 {
		t.Fatal("malformed frame not counted")
	}
	state.Revision++
	state.Networks[0].Nodes[0].Name = "renamed"
	snapshot, err := routing.Compile(state, state.Agents[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Apply(context.Background(), snapshot); err != nil {
		t.Fatal(err)
	}
	if got := a.Counters()["peer_packets_dropped_other"]; got != before {
		t.Fatalf("drops after a new configuration = %d, want %d", got, before)
	}
}

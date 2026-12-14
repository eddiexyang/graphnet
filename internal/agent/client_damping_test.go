package agent

import (
	"errors"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/linkstate"
	"github.com/eddiexyang/graphnet/internal/model"
)

// udpPath stands for the network in front of an Agent's UDP port: what is
// sent to its address reaches the Agent, each sender from an address of its
// own, until the path is cut.
type udpPath struct {
	conn   *net.UDPConn
	target *net.UDPAddr
	cut    atomic.Bool
	mu     sync.Mutex
	out    map[string]*net.UDPConn
}

func newUDPPath(t *testing.T, target int) *udpPath {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	p := &udpPath{conn: conn, target: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: target}, out: map[string]*net.UDPConn{}}
	t.Cleanup(p.close)
	go p.run()
	return p
}

func (p *udpPath) port() uint16 { return uint16(p.conn.LocalAddr().(*net.UDPAddr).Port) }

func (p *udpPath) run() {
	buf := make([]byte, 65536)
	for {
		n, from, err := p.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if p.cut.Load() {
			continue
		}
		p.mu.Lock()
		out := p.out[from.String()]
		if out == nil {
			out, err = net.DialUDP("udp4", nil, p.target)
			if err != nil {
				p.mu.Unlock()
				continue
			}
			p.out[from.String()] = out
			go p.back(out, from)
		}
		p.mu.Unlock()
		out.Write(buf[:n])
	}
}

func (p *udpPath) back(out *net.UDPConn, to *net.UDPAddr) {
	buf := make([]byte, 65536)
	for {
		n, err := out.Read(buf)
		if errors.Is(err, net.ErrClosed) {
			return
		}
		// A send before the Agent listened reports its refusal here.
		if err != nil {
			continue
		}
		if !p.cut.Load() {
			p.conn.WriteToUDP(buf[:n], to)
		}
	}
}

func (p *udpPath) close() {
	p.conn.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, out := range p.out {
		out.Close()
	}
}

// clientEdges runs client A, attached to B and D, and Agents B, C and D,
// with the paths to B and D in front of their ports.
func clientEdges(t *testing.T) (agents []*DataPlane, state model.State, toB, toD *udpPath) {
	agents, _, state = graphAgents(t, model.UDP, streamOptions{}, 4, 4, func(s *model.State) {
		s.Networks[0].FailoverTime = 1000
		s.Networks[0].Nodes[0].Client = true
		s.Agents[0].Endpoints = []model.Endpoint{}
		toB, toD = newUDPPath(t, int(s.Agents[1].ListenPort)), newUDPPath(t, int(s.Agents[3].ListenPort))
		s.Agents[1].Endpoints[0].URL = "udp://127.0.0.1:" + strconv.Itoa(int(toB.port()))
		s.Agents[3].Endpoints[0].URL = "udp://127.0.0.1:" + strconv.Itoa(int(toD.port()))
	})
	return agents, state, toB, toD
}

// linkHealthy reports whether agent has a healthy Link on edge.
func linkHealthy(agent *DataPlane, edge model.ID) bool {
	for _, status := range agent.Report() {
		if status.EdgeID == edge && status.Healthy {
			return true
		}
	}
	return false
}

func clientEdgeState(agent *DataPlane, edge model.ID) linkstate.ClientEdgeView {
	for _, v := range agent.LinkState().ClientEdges {
		if v.Edge == edge {
			return v
		}
	}
	return linkstate.ClientEdgeView{}
}

// outage cuts paths for longer than the network's failover time, then
// restores them and waits until client's Links on edges are healthy again
// and its damping has seen them heal.
func outage(t *testing.T, client *DataPlane, edges []model.ID, paths ...*udpPath) {
	t.Helper()
	for _, p := range paths {
		p.cut.Store(true)
	}
	time.Sleep(1500 * time.Millisecond)
	for _, p := range paths {
		p.cut.Store(false)
	}
	waitFor(t, 15*time.Second, "the client's Links to heal", func() bool {
		for _, edge := range edges {
			if !linkHealthy(client, edge) || clientEdgeState(client, edge).State == linkstate.ClientEdgeDown {
				return false
			}
		}
		return true
	})
}

// A client whose path to B keeps failing while its path to D carries on
// damps the edge to B: its traffic to B goes through D while the edge is
// held, though the edge's Link is healthy again.
func TestClientDampsAnEdgeWhosePathKeepsFailing(t *testing.T) {
	agents, state, toB, _ := clientEdges(t)
	client, network := agents[0], state.Networks[0]
	b, d := network.Nodes[1], network.Nodes[3]
	ab, ad := network.Edges[0].ID, network.Edges[2].ID
	nextHop := func() model.ID {
		next, _, err := client.state.Load().router.NextHop(network.ID, b.Address)
		if err != nil {
			return ""
		}
		return next
	}
	waitFor(t, 15*time.Second, "the client to route to B directly", func() bool { return nextHop() == b.ID })

	outage(t, client, []model.ID{ab, ad}, toB)
	if v := clientEdgeState(client, ab); v.State != linkstate.ClientEdgeHealthy || v.Events != 1 {
		t.Fatalf("after one failure the edge to B is %+v", v)
	}
	outage(t, client, []model.ID{ab, ad}, toB)
	if v := clientEdgeState(client, ab); v.State != linkstate.ClientEdgeDamped || v.RemainingMS <= 0 {
		t.Fatalf("after two failures the edge to B is %+v", v)
	}
	if v := clientEdgeState(client, ad); v.State != linkstate.ClientEdgeHealthy || v.Events != 0 {
		t.Fatalf("the edge to D is %+v", v)
	}
	waitFor(t, 10*time.Second, "the client to route to B through D", func() bool { return nextHop() == d.ID })
	// Link-state converges on the healed Link within the failover time; the
	// hold outlasts it.
	for start := time.Now(); time.Since(start) < 3*time.Second; time.Sleep(10 * time.Millisecond) {
		if next := nextHop(); next != d.ID {
			t.Fatalf("%s after the edge to B was damped the client routes to B through %s", time.Since(start).Round(time.Millisecond), next)
		}
	}
}

// When the client's own network fails, every edge falls silent at once and
// none is to blame: no edge is damped, however often it happens.
func TestClientOutageDampsNoEdge(t *testing.T) {
	agents, state, toB, toD := clientEdges(t)
	client, network := agents[0], state.Networks[0]
	b := network.Nodes[1]
	ab, ad := network.Edges[0].ID, network.Edges[2].ID
	waitFor(t, 15*time.Second, "the client's Links", func() bool { return linkHealthy(client, ab) && linkHealthy(client, ad) })
	for range 3 {
		outage(t, client, []model.ID{ab, ad}, toB, toD)
	}
	for _, edge := range []model.ID{ab, ad} {
		if v := clientEdgeState(client, edge); v.State != linkstate.ClientEdgeHealthy || v.Events != 0 {
			t.Fatalf("after the client's own outages edge %s is %+v", edge, v)
		}
	}
	waitFor(t, 10*time.Second, "the client to route to B directly", func() bool {
		next, _, err := client.state.Load().router.NextHop(network.ID, b.Address)
		return err == nil && next == b.ID
	})
}

package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/agent"
	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/controlcarrier"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/pki"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/store"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
)

// testAPIToken authenticates the tests' live views of the controller.
const testAPIToken = "test-api-token-of-at-least-32-bytes"

// clientNetwork runs Agents A, B and C with user-space stacks in place of TUN
// interfaces, and a controller that knows client node D by initialKey.
type clientNetwork struct {
	state    model.State
	stacks   []*netstack
	runtimes []*agent.DataPlane
	db       *store.Store
	ca       *pki.Authority
	port     string
	// accepted counts connections to the controller.
	accepted *atomic.Int64
	// stopController closes the controller's listener.
	stopController func()
}

func startClientNetwork(t *testing.T, ctx context.Context, clientKey ed25519.PrivateKey, initialKey ed25519.PublicKey, carrier model.Transport) *clientNetwork {
	t.Helper()
	state := testutil.Topology()
	state.Agents = state.Agents[:4]
	n := &state.Networks[0]
	n.Nodes = n.Nodes[:4]
	n.Nodes[3].Client = true
	state.Agents[3].PublicKey = clientKey.Public().(ed25519.PublicKey)
	state.Agents[3].Endpoints = []model.Endpoint{}
	for i := range 3 {
		port := testutil.AgentPort(t)
		state.Agents[i].ListenPort = port
		state.Agents[i].Endpoints = []model.Endpoint{{ID: testutil.ID(30 + i), Transport: carrier, Source: model.Manual, URL: fmt.Sprintf("%s://127.0.0.1:%d", carrier, port)}}
	}
	for i := range n.Edges {
		n.Edges[i].Transports = []model.Transport{carrier}
	}
	n.TCPProxy = model.ReliableTransport(carrier)
	if err := state.Validate(); err != nil {
		t.Fatal(err)
	}
	cn := &clientNetwork{state: state, stacks: make([]*netstack, 3)}
	for i := range 3 {
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = byte(i + 1)
		runtime, err := agent.NewDataPlane(ctx, ed25519.NewKeyFromSeed(seed), agent.DataPlaneOptions{BindHost: "127.0.0.1", TunnelFactory: func(cfg tunnel.Config) (tunnel.Device, error) {
			s, err := newNetstack(cfg)
			cn.stacks[i] = s
			return s, err
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { runtime.Close() })
		cn.runtimes = append(cn.runtimes, runtime)
		snapshot, err := routing.Compile(state, state.Agents[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := runtime.Apply(ctx, snapshot); err != nil {
			t.Fatal(err)
		}
	}
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	cn.db = db
	initial := state
	initial.Agents = append([]model.Agent(nil), state.Agents...)
	initial.Agents[3].PublicKey = initialKey
	current, _ := db.Read()
	if _, err := db.Update(current.Revision, func(s *model.State) error { *s = initial; return nil }); err != nil {
		t.Fatal(err)
	}
	server, err := control.New(db, control.Options{Password: "test-password-123", APIToken: testAPIToken})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { server.Close() })
	if cn.ca, err = pki.LoadOrCreate(db); err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := cn.ca.ServerTLS([]string{"controller.graphnet.test"})
	if err != nil {
		t.Fatal(err)
	}
	rawListener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cn.accepted = new(atomic.Int64)
	tunnel := controlcarrier.NewServer(countingListener{rawListener, cn.accepted}, server, server.TunnelHandler(), tlsConfig)
	go tunnel.Serve()
	var stopped sync.Once
	cn.stopController = func() {
		stopped.Do(func() {
			tunnel.Close()
			tunnel.Wait()
		})
	}
	t.Cleanup(cn.stopController)
	_, cn.port, _ = net.SplitHostPort(rawListener.Addr().String())
	return cn
}

// update changes the state on the controller, which the client follows, and
// on Agents A, B and C.
func (cn *clientNetwork) update(t *testing.T, ctx context.Context, change func(*model.State)) {
	t.Helper()
	change(&cn.state)
	cn.state.Revision++
	for {
		current, err := cn.db.Read()
		if err != nil {
			t.Fatal(err)
		}
		_, err = cn.db.Update(current.Revision, func(s *model.State) error { change(s); return nil })
		if errors.Is(err, store.ErrConflict) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		break
	}
	for i, runtime := range cn.runtimes {
		snapshot, err := routing.Compile(cn.state, cn.state.Agents[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := runtime.Apply(ctx, snapshot); err != nil {
			t.Fatal(err)
		}
	}
}

func (cn *clientNetwork) serveEcho(t *testing.T, node int, port uint16) {
	t.Helper()
	s := cn.stacks[node]
	l, err := gonet.ListenTCP(s.stack, fullAddress(netip.AddrPortFrom(s.address(), port)), s.protocol())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() { defer conn.Close(); io.Copy(conn, conn) }()
		}
	}()
}

// D is a client node attached to A and C, registered by public key: it gets
// its configuration from a real controller and reaches services on B and C.
func TestClientReachesServicesThroughTheNetwork(t *testing.T) {
	for _, carrier := range []model.Transport{model.TCP, model.UDP, model.QUIC} {
		t.Run(string(carrier), func(t *testing.T) { testClientReachesServices(t, carrier) })
	}
}

func testClientReachesServices(t *testing.T, carrier model.Transport) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	// The controller first knows another key for D, so the client's first
	// registration fails; it must recover once the right key is registered.
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cn := startClientNetwork(t, ctx, clientKey, otherKey.Public().(ed25519.PublicKey), carrier)
	state, stacks, db, ca, port := cn.state, cn.stacks, cn.db, cn.ca, cn.port
	n := &state.Networks[0]

	var controls, lookups atomic.Int64
	c, err := Start(ctx, Config{
		Server:     "https://controller.graphnet.test:" + port,
		CA:         ca.PEM,
		PrivateKey: clientKey,
		Control: func(string, string, syscall.RawConn) error {
			controls.Add(1)
			return nil
		},
		Lookup: func(_ context.Context, _, host string) ([]netip.Addr, error) {
			lookups.Add(1)
			if host != "controller.graphnet.test" {
				return nil, fmt.Errorf("unexpected lookup %s", host)
			}
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	time.Sleep(500 * time.Millisecond)
	current, _ := db.Read()
	if _, err := db.Update(current.Revision, func(s *model.State) error { s.Agents[3].PublicKey = state.Agents[3].PublicKey; return nil }); err != nil {
		t.Fatal(err)
	}

	cn.serveEcho(t, 1, 7) // B, two hops from D
	cn.serveEcho(t, 2, 7) // C, a direct neighbor
	payload := bytes.Repeat([]byte("through the GraphNet client\n"), 4096)
	for _, target := range []int{1, 2} {
		dialCtx, stop := context.WithTimeout(ctx, 20*time.Second)
		conn, err := c.DialTCP(dialCtx, netip.AddrPortFrom(n.Nodes[target].Address, 7))
		stop()
		if err != nil {
			t.Fatalf("dial node %d: %v", target, err)
		}
		if _, packetTCP := conn.(*gonet.TCPConn); packetTCP != (carrier == model.UDP) {
			t.Fatalf("dial node %d on %s returned %T", target, carrier, conn)
		}
		if err := conn.SetReadDeadline(time.Now().Add(-time.Second)); err != nil {
			t.Fatal(err)
		}
		var timeout net.Error
		if _, err := conn.Read(make([]byte, 1)); !errors.As(err, &timeout) || !timeout.Timeout() {
			t.Fatalf("read deadline: %v", err)
		}
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		done := make(chan error, 1)
		go func() {
			_, err := conn.Write(payload)
			if err == nil {
				err = conn.(interface{ CloseWrite() error }).CloseWrite()
			}
			done <- err
		}()
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil || !bytes.Equal(got, payload) {
			t.Fatalf("echo from node %d: %v", target, err)
		}
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("echo from node %d did not half-close: %v", target, err)
		}
		if err := <-done; err != nil {
			t.Fatalf("send to node %d: %v", target, err)
		}
		conn.Close()
	}

	// UDP round trip to C.
	udp, err := gonet.DialUDP(stacks[2].stack, ptr(fullAddress(netip.AddrPortFrom(stacks[2].address(), 53))), nil, stacks[2].protocol())
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(buf[:n], from)
		}
	}()
	pc, err := c.ListenUDP(ctx, n.Nodes[2].Address)
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	// UDP may be lost while Links converge; retry as a DNS client would.
	target := net.UDPAddrFromAddrPort(netip.AddrPortFrom(n.Nodes[2].Address, 53))
	buf := make([]byte, 64)
	echoed := false
	for attempt := 0; attempt < 50 && !echoed; attempt++ {
		if _, err := pc.WriteTo([]byte("ping"), target); err != nil {
			t.Fatal(err)
		}
		pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		got, _, err := pc.ReadFrom(buf)
		echoed = err == nil && string(buf[:got]) == "ping"
	}
	if !echoed {
		t.Fatal("no UDP echo through the network")
	}

	if _, err := c.DialTCP(ctx, netip.MustParseAddrPort("10.43.0.1:7")); err == nil {
		t.Fatal("dial outside the network succeeded")
	}
	if controls.Load() == 0 || lookups.Load() == 0 {
		t.Fatalf("socket hooks unused: %d controls, %d lookups", controls.Load(), lookups.Load())
	}
}

func ptr[T any](v T) *T { return &v }

// The client's connection is a session: it follows a route change mid-transfer
// without being reset, and no TCP Link carries its TCP as packets.
func TestClientConnectionFollowsRouteChange(t *testing.T) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cn := startClientNetwork(t, ctx, clientKey, clientKey.Public().(ed25519.PublicKey), model.TCP)
	c, err := Start(ctx, Config{
		Server:     "https://controller.graphnet.test:" + cn.port,
		CA:         cn.ca.PEM,
		PrivateKey: clientKey,
		Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	cn.serveEcho(t, 2, 7)
	// Dial once the client's route to C goes through A, so the connection
	// starts on the path the weight change moves it off.
	nodes := cn.state.Networks[0].Nodes
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		viaA := false
		for _, n := range c.runtime.LinkState().Networks {
			for _, r := range n.Routes {
				viaA = viaA || r.Destination == nodes[2].ID && r.NextHop == nodes[0].ID
			}
		}
		if viaA {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the client's route to C did not go through A")
		}
	}
	dialCtx, stop := context.WithTimeout(ctx, 20*time.Second)
	conn, err := c.DialTCP(dialCtx, netip.AddrPortFrom(nodes[2].Address, 7))
	stop()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	payload := make([]byte, 16<<20) // 8 s at 2 MiB/s, so the route changes mid-transfer
	rand.Read(payload)
	go func() {
		start := time.Now()
		for sent := 0; sent < len(payload); sent += 64 << 10 {
			conn.Write(payload[sent : sent+64<<10])
			if ahead := time.Duration(sent)*time.Second/(2<<20) - time.Since(start); ahead > 0 {
				time.Sleep(ahead)
			}
		}
	}()
	got := make(chan error, 1)
	go func() {
		echo := make([]byte, len(payload))
		_, err := io.ReadFull(conn, echo)
		if err == nil && !bytes.Equal(echo, payload) {
			err = fmt.Errorf("echo changed")
		}
		got <- err
	}()
	// Change the route only once the connection flows through A and B, so
	// the change moves it rather than finding it on the direct path already.
	for deadline := time.Now().Add(10 * time.Second); cn.runtimes[0].Counters()["relay_forwarded_bytes"] == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the connection did not flow through A")
		}
	}
	// D reaches C through A and B (21) until A-D costs 100; then directly (30).
	cn.update(t, ctx, func(s *model.State) { s.Networks[0].Edges[2].Weight = 100 })
	for deadline := time.Now().Add(5 * time.Second); c.runtime.Counters()["session_rebuilds"] == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the client's connection did not move as a session")
		}
	}
	if err := <-got; err != nil {
		t.Fatal(err)
	}
}

func TestUnifiedEphemeralPortAllocationAcrossStreamAndPacketTCP(t *testing.T) {
	ns, err := newNetstack(tunnel.Config{
		Name:    "gnport0",
		Address: netip.MustParsePrefix("10.42.0.9/16"),
		MTU:     1400,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ns.Close()

	// Simulate an active stream-mode connection holding the first ephemeral port (32768).
	streamPort, releaseStream, err := ns.allocPort()
	if err != nil {
		t.Fatal(err)
	}
	defer releaseStream()

	// Allocate and bind a packet-mode TCP endpoint; it must reserve a distinct port (32769)
	// and never collide with streamPort, then return its port to the pool on Close.
	pktPort, releasePkt, err := ns.allocPort()
	if err != nil {
		t.Fatal(err)
	}
	if pktPort == streamPort {
		t.Fatalf("packet-mode TCP collided with stream-mode port %d", streamPort)
	}
	bound, err := ns.bindTCP(pktPort, releasePkt)
	if err != nil {
		t.Fatal("bindTCP failed:", err)
	}
	localAddr, tcpErr := bound.GetLocalAddress()
	if tcpErr != nil {
		t.Fatal(tcpErr)
	}
	if localAddr.Port != pktPort {
		t.Fatalf("bound port = %d, want reserved %d", localAddr.Port, pktPort)
	}
	bound.abortAndRelease()

	ns.portMu.Lock()
	_, stillUsed := ns.ports[pktPort]
	_, streamStillUsed := ns.ports[streamPort]
	ns.portMu.Unlock()
	if stillUsed {
		t.Fatal("closed packet-mode TCP endpoint leaked its reserved port")
	}
	if !streamStillUsed {
		t.Fatal("releasing packet-mode port released stream-mode port")
	}
}

type countingListener struct {
	net.Listener
	accepted *atomic.Int64
}

func (l countingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
	}
	return conn, err
}

// A client behind an HTTPS gateway reuses the connection that registered it
// for its control session's requests. The control WebSocket itself needs its
// own: net/http keeps upgrade requests in a separate idle pool.
func TestClientControlReusesRegistrationConnection(t *testing.T) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cn := startClientNetwork(t, ctx, clientKey, clientKey.Public().(ed25519.PublicKey), model.TCP)
	cn.serveEcho(t, 2, 7)
	c, err := Start(ctx, Config{
		Server:     "https://controller.graphnet.test:" + cn.port,
		CA:         cn.ca.PEM,
		PrivateKey: clientKey,
		Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dialCtx, stop := context.WithTimeout(ctx, 20*time.Second)
	conn, err := c.DialTCP(dialCtx, netip.AddrPortFrom(cn.state.Networks[0].Nodes[2].Address, 7))
	stop()
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := cn.accepted.Load(); got > 2 {
		t.Fatalf("client opened %d connections to the controller, want 2", got)
	}
}

// A restarted client runs the configuration it saved right away: it reaches
// the network while its controller connection hangs, instead of waiting for
// the controller to answer or time out.
func TestRestartedClientRunsSavedConfigurationAtOnce(t *testing.T) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cn := startClientNetwork(t, ctx, clientKey, clientKey.Public().(ed25519.PublicKey), model.TCP)
	cn.serveEcho(t, 2, 7)
	config := Config{
		Server:     "https://controller.graphnet.test:" + cn.port,
		CA:         cn.ca.PEM,
		PrivateKey: clientKey,
		StateFile:  filepath.Join(t.TempDir(), "state.db"),
		Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	}
	target := netip.AddrPortFrom(cn.state.Networks[0].Nodes[2].Address, 7)
	dial := func(c *Client, within time.Duration) error {
		dialCtx, stop := context.WithTimeout(ctx, within)
		defer stop()
		conn, err := c.DialTCP(dialCtx, target)
		if err == nil {
			conn.Close()
		}
		return err
	}
	first, err := Start(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	if err := dial(first, 20*time.Second); err != nil {
		t.Fatal(err)
	}
	first.Close()
	cn.stopController()
	// The controller's address now accepts connections and never answers.
	hang, err := net.Listen("tcp", "127.0.0.1:"+cn.port)
	if err != nil {
		t.Fatal(err)
	}
	defer hang.Close()
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := hang.Accept()
			if err != nil {
				return
			}
			held = append(held, c)
		}
	}()

	second, err := Start(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := dial(second, 3*time.Second); err != nil {
		t.Fatalf("restarted client without a controller: %v", err)
	}
}

// A restarted client whose controller address cannot be dialed directly runs
// its saved configuration and reaches the same address through the network:
// here only B's stack forwards it to the controller. The control session it
// opens that way carries the controller's next change.
func TestClientReachesControllerThroughTheNetwork(t *testing.T) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cn := startClientNetwork(t, ctx, clientKey, clientKey.Public().(ed25519.PublicKey), model.TCP)
	nodes := cn.state.Networks[0].Nodes
	port, _ := strconv.ParseUint(cn.port, 10, 16)
	behind := netip.AddrPortFrom(nodes[1].Address, uint16(port))
	var resolve atomic.Value
	resolve.Store(netip.MustParseAddr("127.0.0.1"))
	var blocked atomic.Int64
	config := Config{
		Server:     "https://controller.graphnet.test:" + cn.port,
		CA:         cn.ca.PEM,
		PrivateKey: clientKey,
		StateFile:  filepath.Join(t.TempDir(), "state.db"),
		Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{resolve.Load().(netip.Addr)}, nil
		},
		Control: func(_, address string, _ syscall.RawConn) error {
			if address == behind.String() {
				blocked.Add(1)
				return syscall.ECONNREFUSED
			}
			return nil
		},
	}
	first, err := Start(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	waitRoute := func(c *Client, to, via model.ID, within time.Duration) bool {
		for deadline := time.Now().Add(within); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
			for _, n := range c.runtime.LinkState().Networks {
				for _, r := range n.Routes {
					if r.Destination == to && r.NextHop == via {
						return true
					}
				}
			}
		}
		return false
	}
	if !waitRoute(first, nodes[2].ID, nodes[0].ID, 15*time.Second) {
		t.Fatal("the first client did not get its configuration")
	}
	first.Close()

	// The controller's name now resolves to an address the host cannot dial,
	// which only B forwards to the controller.
	resolve.Store(behind.Addr())
	l, err := gonet.ListenTCP(cn.stacks[1].stack, fullAddress(behind), cn.stacks[1].protocol())
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	var forwarded atomic.Int64
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			forwarded.Add(1)
			go func() {
				defer conn.Close()
				upstream, err := net.Dial("tcp", "127.0.0.1:"+cn.port)
				if err != nil {
					return
				}
				defer upstream.Close()
				go io.Copy(upstream, conn)
				io.Copy(conn, upstream)
			}()
		}
	}()
	second, err := Start(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	for deadline := time.Now().Add(15 * time.Second); forwarded.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the controller was not reached through the network (%d direct dials blocked)", blocked.Load())
		}
	}
	if blocked.Load() == 0 {
		t.Fatal("the direct address was not tried first")
	}
	// D reaches C through A until A-D costs 100; then directly.
	cn.update(t, ctx, func(s *model.State) { s.Networks[0].Edges[2].Weight = 100 })
	if !waitRoute(second, nodes[2].ID, nodes[2].ID, 15*time.Second) {
		t.Fatal("the controller's change did not reach the client through the network")
	}
}

// While someone watches live telemetry, the client reports its link metrics
// on every tick instead of every idle report interval.
func TestLiveViewSpeedsUpReports(t *testing.T) {
	_, clientKey, _ := ed25519.GenerateKey(rand.Reader)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cn := startClientNetwork(t, ctx, clientKey, clientKey.Public().(ed25519.PublicKey), model.TCP)
	c, err := Start(ctx, Config{
		Server:     "https://controller.graphnet.test:" + cn.port,
		CA:         cn.ca.PEM,
		PrivateKey: clientKey,
		Lookup: func(context.Context, string, string) ([]netip.Addr, error) {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(cn.ca.PEM)
	httpClient := &http.Client{Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "controller.graphnet.test"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, "127.0.0.1:"+cn.port)
		},
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://controller.graphnet.test:"+cn.port+"/api/v1/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+testAPIToken)
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("live view: %s", resp.Status)
	}
	client := cn.state.Agents[3].ID
	type snapshot struct {
		Agents []struct {
			AgentID    model.ID           `json:"agent_id"`
			Connected  bool               `json:"connected"`
			ReportedAt time.Time          `json:"reported_at"`
			Links      []model.LinkStatus `json:"links"`
		} `json:"agents"`
	}
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(make([]byte, 1<<20), 16<<20)
	// next returns when the controller last had a full report of the
	// client's, once its Links are up.
	next := func() (time.Time, bool) {
		for lines.Scan() {
			data, ok := strings.CutPrefix(lines.Text(), "data: ")
			if !ok {
				continue
			}
			var s snapshot
			if err := json.Unmarshal([]byte(data), &s); err != nil {
				t.Fatal(err)
			}
			for _, a := range s.Agents {
				if a.AgentID != client || !a.Connected {
					continue
				}
				healthy := false
				for _, l := range a.Links {
					healthy = healthy || l.Healthy && l.RTTMillis > 0
				}
				return a.ReportedAt, healthy
			}
			return time.Time{}, false
		}
		t.Fatalf("live view ended: %v", lines.Err())
		return time.Time{}, false
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, up := next(); up {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("client links never came up")
		}
	}
	// Let reports of the client's Links coming up settle.
	for settle := time.Now().Add(5 * time.Second); time.Now().Before(settle); {
		next()
	}
	reports := map[time.Time]bool{}
	for window := time.Now().Add(10 * time.Second); time.Now().Before(window); {
		if at, _ := next(); !at.IsZero() {
			reports[at] = true
		}
	}
	// Idle, the client would report once in 30 s; watched, every 2 s tick
	// whose metrics moved.
	if len(reports) < 3 {
		t.Fatalf("%d reports in 10 s of live view", len(reports))
	}
}

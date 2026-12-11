package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	mrand "math/rand/v2"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

func ingressCount(agent *DataPlane) int {
	agent.sessions.mu.Lock()
	defer agent.sessions.mu.Unlock()
	return len(agent.sessions.ingress)
}

func relaying(agent *DataPlane) int {
	agent.sessions.mu.Lock()
	defer agent.sessions.mu.Unlock()
	return len(agent.sessions.relays)
}

// pacedWrite and pacedRead move p in 64-KiB steps at most rate bytes per
// second, so a transfer lasts while the test changes the graph.
func pacedWrite(w io.Writer, p []byte, rate int) error {
	start := time.Now()
	for sent := 0; sent < len(p); {
		n := min(64<<10, len(p)-sent)
		if _, err := w.Write(p[sent : sent+n]); err != nil {
			return err
		}
		sent += n
		if ahead := time.Duration(sent)*time.Second/time.Duration(rate) - time.Since(start); ahead > 0 {
			time.Sleep(ahead)
		}
	}
	return nil
}

func pacedRead(r io.Reader, rate int) ([]byte, error) {
	var out bytes.Buffer
	buf := make([]byte, 64<<10)
	start := time.Now()
	for {
		n, err := r.Read(buf)
		out.Write(buf[:n])
		if err == io.EOF {
			return out.Bytes(), nil
		}
		if err != nil {
			return out.Bytes(), err
		}
		if ahead := time.Duration(out.Len())*time.Second/time.Duration(rate) - time.Since(start); ahead > 0 {
			time.Sleep(ahead)
		}
	}
}

// sessionExchange sends size bytes each way between A (device 0) and the node
// at index target at rate, and calls during once they are flowing.
func sessionExchange(t *testing.T, devices []*kernelTUN, state model.State, target, size, rate int, during func()) {
	t.Helper()
	address := state.Networks[0].Nodes[target].Address
	listener, err := gonet.ListenTCP(devices[target].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 8090}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	request, response := make([]byte, size), make([]byte, size)
	rand.Read(request)
	rand.Read(response)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	serverErr := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverErr <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(60 * time.Second))
		written := make(chan error, 1)
		go func() {
			err := pacedWrite(conn, response, rate)
			if err == nil {
				err = conn.(*gonet.TCPConn).CloseWrite()
			}
			written <- err
		}()
		raw, err := pacedRead(conn, rate)
		if err == nil && !bytes.Equal(raw, request) {
			err = errors.New("request bytes changed")
		}
		serverErr <- errors.Join(err, <-written)
	}()
	conn, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 8090, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	clientErr := make(chan error, 1)
	go func() {
		err := pacedWrite(conn, request, rate)
		if err == nil {
			err = conn.CloseWrite()
		}
		clientErr <- err
	}()
	got := make(chan error, 1)
	go func() {
		raw, err := pacedRead(conn, rate)
		if err == nil && !bytes.Equal(raw, response) {
			err = errors.New("response bytes changed")
		}
		got <- err
	}()
	time.Sleep(200 * time.Millisecond)
	if during != nil {
		during()
	}
	for _, c := range []chan error{clientErr, got, serverErr} {
		if err := <-c; err != nil {
			t.Fatal(err)
		}
	}
}

func applyAll(t *testing.T, agents []*DataPlane, state model.State) {
	t.Helper()
	for i, agent := range agents {
		if agent == nil {
			continue
		}
		snapshot, err := routing.Compile(state, state.Agents[i].ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := agent.Apply(context.Background(), snapshot); err != nil {
			t.Fatal(err)
		}
	}
}

// A connection over TCP Links between current Agents is a session.
func TestTCPConnectionIsSession(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2)
	sessionExchange(t, devices, state, 2, 1<<20, 4<<20, func() {
		if ingressCount(agents[0]) != 1 || relaying(agents[1]) != 1 {
			t.Errorf("ingress sessions %d, relayed chains %d", ingressCount(agents[0]), relaying(agents[1]))
		}
	})
}

// A weight change moves an established connection to the new path while both
// directions are busy; nothing is reset or lost.
func TestTCPSessionFollowsRouteChange(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 4, 4)
	sessionExchange(t, devices, state, 2, 12<<20, 4<<20, func() {
		waitFor(t, 5*time.Second, "a chain through B", func() bool { return relaying(agents[1]) > 0 })
		state.Revision++
		state.Networks[0].Edges[0].Weight = 100 // A-B-C now costs 110, A-D-C 31
		applyAll(t, agents, state)
		waitFor(t, 10*time.Second, "the chain to move to D", func() bool { return relaying(agents[3]) > 0 && relaying(agents[1]) == 0 })
	})
	if agents[0].Counters()["session_rebuilds"] == 0 {
		t.Fatal("no rebuild counted")
	}
	waitFor(t, 5*time.Second, "ended sessions to release what they kept", func() bool {
		for _, agent := range agents {
			if agent.Counters()["session_retained_bytes"] != 0 {
				return false
			}
		}
		return true
	})
}

// A relay that fails mid-transfer loses what it buffered; the ingress
// rebuilds on the next path from what the egress delivered.
func TestTCPSessionSurvivesRelayFailure(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 4, 4)
	sessionExchange(t, devices, state, 2, 24<<20, 2<<20, func() {
		waitFor(t, 5*time.Second, "a chain through B", func() bool { return relaying(agents[1]) > 0 })
		agents[1].Close()
		waitFor(t, 30*time.Second, "the chain to move to D", func() bool { return relaying(agents[3]) > 0 })
	})
}

// The only path's Links fail and come back while the connection is busy; it
// waits and continues on the new Links.
func TestTCPSessionSurvivesLinkFlap(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2)
	sessionExchange(t, devices, state, 2, 8<<20, 2<<20, func() {
		waitFor(t, 5*time.Second, "a chain through B", func() bool { return relaying(agents[1]) > 0 })
		for _, enabled := range []bool{false, true} {
			state.Revision++
			state.Networks[0].Edges[0].Enabled = enabled
			applyAll(t, agents, state)
			time.Sleep(500 * time.Millisecond)
		}
		waitFor(t, 20*time.Second, "the chain back through B", func() bool { return relaying(agents[1]) > 0 })
	})
}

// The configuration drops the Edge the session's chain crossed into its
// egress; the egress keeps the session and the ingress replays it on the
// path left.
func TestTCPSessionSurvivesEgressEdgeRemoval(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 4, 4)
	sessionExchange(t, devices, state, 2, 24<<20, 2<<20, func() {
		waitFor(t, 5*time.Second, "a chain through B", func() bool { return relaying(agents[1]) > 0 })
		state.Revision++
		state.Networks[0].Edges[1].Enabled = false // B-C, the egress's Edge
		applyAll(t, agents, state)
		waitFor(t, 30*time.Second, "the chain to move to D", func() bool { return relaying(agents[3]) > 0 })
	})
}

// A FIN or reset that arrives while the session moves to a new path still
// reaches the other end exactly as sent.
func TestTCPSessionEndsDuringReroute(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 4, 4)
	debugSessions(t, agents)
	address := state.Networks[0].Nodes[2].Address
	listener, err := gonet.ListenTCP(devices[2].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 8091}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ends := make(chan error, 16)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				// Half read, the greeting makes the client's close a reset.
				_, err := conn.Write([]byte("hi"))
				var raw []byte
				if err == nil {
					raw, err = io.ReadAll(conn)
				}
				if err == nil {
					_, err = conn.Write(raw)
				}
				ends <- err
			}()
		}
	}()
	weight := uint32(100)
	// 20 FINs and 20 resets, each at a random moment within 200 ms of a route
	// change.
	for i := range 40 {
		abort := i%2 == 1
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		conn, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 8091, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		payload := make([]byte, 256<<10)
		rand.Read(payload)
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		// The end and the route change race. A reset needs unread bytes when
		// the client closes: it takes one byte of the greeting and leaves the
		// other.
		if abort {
			conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				t.Fatal(err)
			}
		}
		delay := time.Duration(mrand.Int64N(int64(200 * time.Millisecond)))
		go func() {
			time.Sleep(delay)
			if abort {
				conn.Close()
			} else {
				conn.CloseWrite()
			}
		}()
		state.Revision++
		state.Networks[0].Edges[0].Weight, weight = weight, 110-weight
		applyAll(t, agents, state)
		if abort {
			if err := <-ends; err == nil {
				t.Fatal("server saw a clean end after a reset")
			}
		} else {
			conn.SetReadDeadline(time.Now().Add(15 * time.Second))
			echo, err := io.ReadAll(conn)
			if err != nil || !bytes.Equal(echo, append([]byte("hi"), payload...)) {
				t.Fatalf("connection %d: %d bytes back, %v", i, len(echo), err)
			}
			if err := <-ends; err != nil {
				t.Fatal(err)
			}
			conn.Close()
		}
		cancel()
		time.Sleep(300 * time.Millisecond)
	}
}

// Connections whose receivers stopped reading keep at most a send buffer
// each, without holding back another connection of the same Agents.
func TestTCPSessionStalledConnectionsDoNotBlockOthers(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2)
	address := state.Networks[0].Nodes[2].Address
	listen := func(port uint16) *gonet.TCPListener {
		listener, err := gonet.ListenTCP(devices[2].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: port}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { listener.Close() })
		return listener
	}
	dial := func(port uint16) net.Conn {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		conn, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), port, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		return conn
	}

	// Receivers that accept and never read.
	stalled := listen(8091)
	go func() {
		for {
			conn, err := stalled.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { conn.Close() })
		}
	}()
	payload := make([]byte, 96<<20)
	for range 2 {
		conn := dial(8091)
		conn.SetWriteDeadline(time.Now().Add(60 * time.Second))
		go conn.Write(payload)
	}
	// They stop once each end keeps its send buffer.
	var held uint64
	waitFor(t, 30*time.Second, "the stalled connections to stop", func() bool {
		now := agents[0].Counters()["session_retained_bytes"]
		stopped := now > 0 && now == held
		held = now
		time.Sleep(200 * time.Millisecond)
		return stopped
	})
	if limit := 2 * hop.SendBuffer(); held > limit {
		t.Fatalf("the stalled connections keep %d bytes, more than their send buffers' %d", held, limit)
	}

	active := listen(8092)
	request := make([]byte, 4<<20)
	rand.Read(request)
	served := make(chan error, 1)
	go func() {
		conn, err := active.Accept()
		if err != nil {
			served <- err
			return
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(20 * time.Second))
		got, err := io.ReadAll(conn)
		if err == nil && !bytes.Equal(got, request) {
			err = errors.New("request bytes changed")
		}
		if err == nil {
			_, err = conn.Write([]byte("done"))
		}
		served <- err
	}()
	conn := dial(8092)
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	if _, err := conn.Write(request); err != nil {
		t.Fatal("the active connection could not send:", err)
	}
	if err := conn.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	reply, err := io.ReadAll(conn)
	if err != nil || string(reply) != "done" {
		t.Fatal("the active connection got no reply:", err)
	}
	if err := <-served; err != nil {
		t.Fatal(err)
	}
}

// debugSessions logs the session decisions while t runs and, if t fails,
// every agent's sessions, so a failure on a CI runner explains itself.
func debugSessions(t *testing.T, agents []*DataPlane) {
	previous := slog.SetLogLoggerLevel(slog.LevelDebug)
	t.Cleanup(func() {
		slog.SetLogLoggerLevel(previous)
		if !t.Failed() {
			return
		}
		for i, agent := range agents {
			if agent == nil {
				continue
			}
			agent.sessions.mu.Lock()
			t.Logf("agent %d: %d ingress, %d egress, %d ended, %d relays", i, len(agent.sessions.ingress), len(agent.sessions.egress), len(agent.sessions.ended), len(agent.sessions.relays))
			id := func(key sessionKey) string { text, _ := key.conn.MarshalText(); return string(text) }
			for key, entry := range agent.sessions.ingress {
				state := "no end"
				if entry.end != nil {
					state = entry.end.DebugState()
				}
				t.Logf("agent %d ingress %s: %s", i, id(key), state)
			}
			for key, entry := range agent.sessions.egress {
				state := "no end"
				if entry.end != nil {
					state = entry.end.DebugState()
				}
				t.Logf("agent %d egress %s: %s", i, id(key), state)
			}
			for key, tomb := range agent.sessions.ended {
				t.Logf("agent %d ended %s at %s clean=%t", i, id(key), tomb.at.Format(time.RFC3339Nano), tomb.clean)
			}
			agent.sessions.mu.Unlock()
		}
	})
}

// A connection that enters before its first hop carries streams waits for
// one and is resumable: no connection crosses the network as a plain stream.
// Whether a dial meets a Link not yet carrying streams depends on timing, so
// each round starts from Agents that just applied their configuration.
func TestAccessBeforeStreamsIsResumable(t *testing.T) {
	for round := range 6 {
		agents, devices, state := graphAgents(t, model.TCP, streamOptions{unready: true}, 2, 1)
		network := state.Networks[0].ID
		a, b := state.Networks[0].Nodes[0], state.Networks[0].Nodes[1]
		listener, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(b.Address.As4()), Port: 8093}, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
			}
		}()
		request, err := tcpRequest(agents[0].state.Load().router, network, netip.AddrPortFrom(a.Address, 40004), netip.AddrPortFrom(b.Address, 8093), 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		var conn streamproxy.Conn
		for conn == nil {
			if conn, err = agents[0].openAccessTCP(ctx, request); err != nil && (!errors.Is(err, streamproxy.ErrNoRoute) || ctx.Err() != nil) {
				t.Fatal(err)
			}
		}
		agents[0].sessions.mu.Lock()
		sessions := len(agents[0].sessions.ingress)
		agents[0].sessions.mu.Unlock()
		conn.Close()
		cancel()
		listener.Close()
		for _, agent := range agents {
			agent.Close()
		}
		if sessions != 1 {
			t.Fatalf("round %d: the connection is not resumable: %d sessions at its ingress", round, sessions)
		}
	}
}

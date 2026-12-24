package agent

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
)

// orphanSession opens a connection from A to a service on C and returns both
// of its ends once a byte crossed each way.
func orphanSession(t *testing.T, devices []*kernelTUN, state model.State, port uint16) (client, server net.Conn) {
	t.Helper()
	address := tcpip.AddrFrom4(state.Networks[0].Nodes[2].Address.As4())
	listener, err := gonet.ListenTCP(devices[2].stack, tcpip.FullAddress{NIC: 1, Addr: address, Port: port}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	accepted := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			accepted <- conn
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client, err = devices[0].dialTCP(ctx, address, port, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	select {
	case server = <-accepted:
	case <-ctx.Done():
		t.Fatal("the service accepted no connection")
	}
	t.Cleanup(func() { server.Close() })
	one := make([]byte, 1)
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Read(one); err != nil {
		t.Fatal(err)
	}
	if _, err := server.Write([]byte("y")); err != nil {
		t.Fatal(err)
	}
	if _, err := client.Read(one); err != nil {
		t.Fatal(err)
	}
	// The application waits for what the service sends, as a connection
	// entering through a TUN has its relay waiting: an embedded client's
	// session learns that its chain failed from its reads and writes.
	go io.Copy(io.Discard, client)
	return client, server
}

// released waits up to limit for the egress to reset the service's
// connection and returns how long that took.
func released(t *testing.T, server net.Conn, limit time.Duration) time.Duration {
	t.Helper()
	start := time.Now()
	server.SetReadDeadline(start.Add(limit))
	_, err := server.Read(make([]byte, 1))
	if err == nil {
		t.Fatal("the service received a byte nobody sent")
	}
	if errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the egress kept the connection for %v", limit)
	}
	return time.Since(start)
}

// An ingress that ends a session while no path reaches its egress tells the
// egress once a path is back, when the egress asks for a chain: the egress
// lets the connection go then, not after its orphan lifetime.
func TestEgressReleasedOnIngressAnswer(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2)
	_, server := orphanSession(t, devices, state, 8095)

	// B-C goes away: both ends lose the chain, and the egress asks the
	// ingress for another.
	state.Revision++
	state.Networks[0].Edges[1].Enabled = false
	applyAll(t, agents, state)
	waitFor(t, 10*time.Second, "the egress to ask for a chain", func() bool {
		return agents[2].Counters()["session_replay_requests"] > 0
	})
	waitFor(t, 10*time.Second, "the ingress to lose its chain", func() bool {
		return agents[0].Counters()["session_hop_failures"] > 0
	})
	// The ingress ends the session meanwhile: its reset reaches nobody.
	agents[0].sessions.mu.Lock()
	var ends []*streamproxy.End
	for _, s := range agents[0].sessions.ingress {
		ends = append(ends, s.end)
	}
	agents[0].sessions.mu.Unlock()
	if len(ends) != 1 {
		t.Fatalf("%d ingress sessions, want 1", len(ends))
	}
	ends[0].Abort()

	// The path is back.
	state.Revision++
	state.Networks[0].Edges[1].Enabled = true
	applyAll(t, agents, state)
	lifetime := model.PathLossLifetime(model.DefaultFailoverTime)
	took := released(t, server, lifetime)
	t.Logf("the egress let the connection go %v after the path came back", took)
	if took > 5*time.Second {
		t.Errorf("the egress let the connection go %v after the path came back, want within 5s: its orphan lifetime is %v", took, lifetime)
	}
	if gone := agents[2].Counters()["session_gone"]; gone != 1 {
		t.Errorf("session_gone = %d at the egress, want 1", gone)
	}
}

// A relay whose upstream Edge lost its Links resets its part of the chain at
// once, so the egress waits one orphan lifetime from then, not two.
func TestEgressWaitsOneLifetimeWhenTheIngressGoes(t *testing.T) {
	const failover = 2 * time.Second
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 3, 2, func(s *model.State) {
		s.Networks[0].FailoverTime = uint32(failover.Milliseconds())
	})
	_, server := orphanSession(t, devices, state, 8096)
	lifetime := model.PathLossLifetime(failover)

	agents[0].Close() // the ingress's Agent goes without a word
	took := released(t, server, 4*lifetime)
	t.Logf("the egress let the connection go %v after the ingress's Agent closed; orphan lifetime %v", took, lifetime)
	// The relay sees its upstream Edge without Links within a second, its
	// reroute check's period; the egress then waits one lifetime.
	if took < lifetime-time.Second || took > lifetime+3*time.Second {
		t.Errorf("the egress let the connection go %v after the ingress's Agent closed, want one orphan lifetime, %v, after the relay noticed", took, lifetime)
	}
}

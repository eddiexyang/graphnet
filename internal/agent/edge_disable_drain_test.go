package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
)

// delayingTCPProxy forwards TCP streams in both directions with a fixed
// one-way delay while preserving TCP half-close (CloseWrite) ordering.
func delayingTCPProxy(t *testing.T, upstream string, oneWay time.Duration) string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var workers sync.WaitGroup
	pipe := func(dst, src *net.TCPConn) {
		type chunk struct {
			at   time.Time
			data []byte
			eof  bool
		}
		ch := make(chan chunk, 4096)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for item := range ch {
				if wait := time.Until(item.at); wait > 0 {
					timer := time.NewTimer(wait)
					select {
					case <-timer.C:
					case <-ctx.Done():
						timer.Stop()
						return
					}
				}
				if item.eof {
					_ = dst.CloseWrite()
					return
				}
				if _, err := dst.Write(item.data); err != nil {
					_ = dst.Close()
					return
				}
			}
		}()
		buf := make([]byte, 32*1024)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				cp := bytes.Clone(buf[:n])
				select {
				case ch <- chunk{at: time.Now().Add(oneWay), data: cp}:
				case <-ctx.Done():
					close(ch)
					<-done
					return
				}
			}
			if err != nil {
				if err == io.EOF {
					select {
					case ch <- chunk{at: time.Now().Add(oneWay), eof: true}:
					case <-ctx.Done():
					}
					close(ch)
					<-done
					return
				}
				// Hard error / RST: abort peer immediately to mirror TCP reset.
				_ = dst.SetLinger(0)
				_ = dst.Close()
				close(ch)
				<-done
				return
			}
		}
	}
	workers.Add(1)
	go func() {
		defer workers.Done()
		for {
			incoming, err := listener.Accept()
			if err != nil {
				return
			}
			workers.Add(1)
			go func() {
				defer workers.Done()
				defer incoming.Close()
				outgoing, err := (&net.Dialer{}).DialContext(ctx, "tcp4", upstream)
				if err != nil {
					return
				}
				defer outgoing.Close()
				stop := context.AfterFunc(ctx, func() { incoming.Close(); outgoing.Close() })
				defer stop()
				inTCP, outTCP := incoming.(*net.TCPConn), outgoing.(*net.TCPConn)
				_ = inTCP.SetNoDelay(true)
				_ = outTCP.SetNoDelay(true)
				var wg sync.WaitGroup
				wg.Add(2)
				go func() { defer wg.Done(); pipe(outTCP, inTCP) }()
				go func() { defer wg.Done(); pipe(inTCP, outTCP) }()
				wg.Wait()
			}()
		}
	}()
	t.Cleanup(func() { cancel(); listener.Close(); workers.Wait() })
	return listener.Addr().String()
}

func makeICMPEcho(src, dst netip.Addr, id, seq uint16, echoType byte) []byte {
	pkt := make([]byte, 28)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(len(pkt)))
	pkt[8] = 64 // TTL
	pkt[9] = 1  // ICMP
	copy(pkt[12:16], src.AsSlice())
	copy(pkt[16:20], dst.AsSlice())
	binary.BigEndian.PutUint16(pkt[10:12], ipChecksum(pkt[:20]))
	pkt[20] = echoType // 8=request, 0=reply
	binary.BigEndian.PutUint16(pkt[24:26], id)
	binary.BigEndian.PutUint16(pkt[26:28], seq)
	binary.BigEndian.PutUint16(pkt[22:24], ipChecksum(pkt[20:]))
	return pkt
}

func ipChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func setupTriangle(t *testing.T, directOneWay, relayOneWay time.Duration) (model.State, [3]*DataPlane, [3]*packetTestTUN) {
	t.Helper()
	state := testutil.Topology()
	state.Agents = state.Agents[:3]
	state.Networks[0].Nodes = state.Networks[0].Nodes[:3]
	n0, n1, n2 := state.Networks[0].Nodes[0].ID, state.Networks[0].Nodes[1].ID, state.Networks[0].Nodes[2].ID

	// Build explicit 3-edge triangle:
	//   edge 0: n0 <-> n1 (weight 50)
	//   edge 1: n1 <-> n2 (weight 55)
	//   edge 2: n0 <-> n2 (weight 100) -- direct preferred, backup via n1 costs 105
	state.Networks[0].Edges = []model.Edge{
		{ID: testutil.ID(101), A: n0, B: n1, Weight: 50, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true}},
		{ID: testutil.ID(102), A: n1, B: n2, Weight: 55, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true}},
		{ID: testutil.ID(103), A: n0, B: n2, Weight: 100, Enabled: true, Transports: []model.Transport{model.TCP}, Methods: model.ConnectionMethods{IPv4Direct: true}},
	}

	for i := range state.Agents {
		port := testutil.AgentPort(t)
		state.Agents[i].ListenPort = port
		state.Agents[i].Endpoints = nil
	}
	// Put a delaying TCP proxy in front of node 2's TCP listener so direct
	// connections to node 2 experience ~2*directOneWay RTT, and in front of
	// node 1 for relay delay. Node 0 has no manual endpoint so connections
	// go through the proxies deterministically.
	proxy1 := delayingTCPProxy(t, fmt.Sprintf("127.0.0.1:%d", state.Agents[1].ListenPort), relayOneWay)
	proxy2 := delayingTCPProxy(t, fmt.Sprintf("127.0.0.1:%d", state.Agents[2].ListenPort), directOneWay)
	state.Agents[1].Endpoints = []model.Endpoint{{ID: testutil.ID(31), Transport: model.TCP, Source: model.Manual, URL: "tcp://" + proxy1}}
	state.Agents[2].Endpoints = []model.Endpoint{{ID: testutil.ID(32), Transport: model.TCP, Source: model.Manual, URL: "tcp://" + proxy2}}

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	var agents [3]*DataPlane
	var devices [3]*packetTestTUN
	for _, i := range []int{1, 2, 0} {
		idx := i
		seed := make([]byte, ed25519.SeedSize)
		seed[0] = byte(idx + 1)
		dp, err := NewDataPlane(ctx, ed25519.NewKeyFromSeed(seed), DataPlaneOptions{
			BindHost: "127.0.0.1",
			TunnelFactory: func(config tunnel.Config) (tunnel.Device, error) {
				devices[idx] = &packetTestTUN{config: config, in: make(chan []byte, 1024), out: make(chan []byte, 1024), done: make(chan struct{})}
				return devices[idx], nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		agents[idx] = dp
		t.Cleanup(func() { dp.Close() })
		snap, err := routing.Compile(state, state.Agents[idx].ID)
		if err != nil {
			t.Fatal(err)
		}
		if err := dp.Apply(ctx, snap); err != nil {
			t.Fatal(err)
		}
	}

	// Wait until all 3 edges are healthy on all 3 agents and link-state DB converged.
	waitFor(t, 15*time.Second, "all 3 triangle edges healthy and direct route active", func() bool {
		for _, dp := range agents {
			healthy := 0
			for _, st := range dp.Report() {
				if st.Active && st.Healthy {
					healthy++
				}
			}
			if healthy != 2 {
				return false
			}
			ls := dp.LinkState()
			if len(ls.Networks) != 1 || len(ls.Networks[0].Database) != 2 {
				return false
			}
		}
		r0 := installedRoute(agents[0], n2)
		r2 := installedRoute(agents[2], n0)
		return r0.NextHop == n2 && r0.Cost == 100 && r2.NextHop == n0 && r2.Cost == 100
	})

	return state, agents, devices
}

func runDisableDirectEdgeScenario(t *testing.T, peerApplyDelay time.Duration) {
	t.Helper()
	state, agents, devices := setupTriangle(t, 45*time.Millisecond, 25*time.Millisecond)
	addr0 := state.Networks[0].Nodes[0].Address
	addr2 := state.Networks[0].Nodes[2].Address
	n1 := state.Networks[0].Nodes[1].ID
	n2 := state.Networks[0].Nodes[2].ID

	// Echo responder on node 2 TUN.
	echoStop := make(chan struct{})
	var echoWG sync.WaitGroup
	echoWG.Add(1)
	go func() {
		defer echoWG.Done()
		for {
			select {
			case <-echoStop:
				return
			case pkt := <-devices[2].out:
				if len(pkt) >= 28 && pkt[9] == 1 && pkt[20] == 8 {
					id := binary.BigEndian.Uint16(pkt[24:26])
					seq := binary.BigEndian.Uint16(pkt[26:28])
					reply := makeICMPEcho(addr2, addr0, id, seq, 0)
					select {
					case devices[2].in <- reply:
					case <-echoStop:
						return
					}
				}
			}
		}
	}()
	t.Cleanup(func() { close(echoStop); echoWG.Wait() })

	// Collect replies on node 0 TUN.
	var mu sync.Mutex
	received := map[uint16]byte{} // seq -> TTL
	var rxCount atomic.Int64
	rxStop := make(chan struct{})
	var rxWG sync.WaitGroup
	rxWG.Add(1)
	go func() {
		defer rxWG.Done()
		for {
			select {
			case <-rxStop:
				return
			case pkt := <-devices[0].out:
				if len(pkt) >= 28 && pkt[9] == 1 && pkt[20] == 0 {
					seq := binary.BigEndian.Uint16(pkt[26:28])
					mu.Lock()
					received[seq] = pkt[8]
					mu.Unlock()
					rxCount.Add(1)
				}
			}
		}
	}()
	t.Cleanup(func() { close(rxStop); rxWG.Wait() })

	// Send continuous ICMP echo requests every 5ms (~18 packets in flight across 90ms RTT).
	const echoID = 0x1234
	var sent atomic.Uint32
	sendDone := make(chan struct{})
	go func() {
		defer close(sendDone)
		ticker := time.NewTicker(5 * time.Millisecond)
		defer ticker.Stop()
		for seq := uint16(1); seq <= 140; seq++ {
			<-ticker.C
			pkt := makeICMPEcho(addr0, addr2, echoID, seq, 8)
			devices[0].in <- pkt
			sent.Store(uint32(seq))
		}
	}()

	// Let steady-state direct traffic fill the 90ms pipe (~25 packets).
	waitFor(t, 5*time.Second, "steady state replies before disable", func() bool {
		return rxCount.Load() >= 20
	})

	// Disable direct edge n0 <-> n2 with asymmetric control-plane delivery.
	state.Revision++
	state.Networks[0].Edges[2].Enabled = false
	snaps := make([]model.Snapshot, 3)
	for i := range 3 {
		var err error
		snaps[i], err = routing.Compile(state, state.Agents[i].ID)
		if err != nil {
			t.Fatal(err)
		}
	}

	applyErr := make(chan error, 3)
	var applyWG sync.WaitGroup
	// Node 0 applies at t=0.
	if err := agents[0].Apply(context.Background(), snaps[0]); err != nil {
		t.Fatalf("agent 0 apply: %v", err)
	}
	// Node 1 applies at t=20ms.
	applyWG.Add(1)
	go func() {
		defer applyWG.Done()
		time.Sleep(20 * time.Millisecond)
		applyErr <- agents[1].Apply(context.Background(), snaps[1])
	}()
	// Node 2 applies at t=peerApplyDelay.
	applyWG.Add(1)
	go func() {
		defer applyWG.Done()
		time.Sleep(peerApplyDelay)
		applyErr <- agents[2].Apply(context.Background(), snaps[2])
	}()
	applyWG.Wait()
	close(applyErr)
	for err := range applyErr {
		if err != nil {
			t.Fatalf("peer apply: %v", err)
		}
	}

	// Verify node 0 routed through node 1.
	waitFor(t, 5*time.Second, "node 0 routes via relay node 1", func() bool {
		r := installedRoute(agents[0], n2)
		return r.NextHop == n1
	})

	<-sendDone
	// Wait up to 1s for all in-flight replies to arrive.
	deadline := time.Now().Add(time.Second)
	for rxCount.Load() < int64(sent.Load()) && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	totalSent := int(sent.Load())
	mu.Lock()
	var lost []uint16
	var ttl64, ttl63 int
	for seq := uint16(1); seq <= uint16(totalSent); seq++ {
		ttl, ok := received[seq]
		if !ok {
			lost = append(lost, seq)
			continue
		}
		if ttl == 64 {
			ttl64++
		} else if ttl == 63 {
			ttl63++
		}
	}
	mu.Unlock()

	c0 := agents[0].Counters()
	c2 := agents[2].Counters()
	t.Logf("peerApplyDelay=%v sent=%d received=%d lost=%d (seqs=%v) direct_ttl64=%d relay_ttl63=%d node0_drop_peer=%d node0_drop_unreach=%d node2_drop_peer=%d node2_drop_unreach=%d",
		peerApplyDelay, totalSent, totalSent-len(lost), len(lost), lost, ttl64, ttl63,
		c0["peer_packets_dropped_peer"], c0["peer_packets_dropped_unreachable"],
		c2["peer_packets_dropped_peer"], c2["peer_packets_dropped_unreachable"])

	if ttl64 == 0 || ttl63 == 0 {
		t.Fatalf("expected packets on both direct (ttl64=%d) and relay (ttl63=%d) paths", ttl64, ttl63)
	}
	if len(lost) > 0 {
		t.Fatalf("lost %d/%d packets during direct edge disable (seqs=%v)", len(lost), totalSent, lost)
	}
}

func TestDisableDirectEdgeZeroLoss(t *testing.T) {
	t.Run("asymmetric_apply_48ms", func(t *testing.T) {
		runDisableDirectEdgeScenario(t, 48*time.Millisecond)
	})
	t.Run("peer_apply_late_150ms", func(t *testing.T) {
		runDisableDirectEdgeScenario(t, 150*time.Millisecond)
	})
}

func TestRevokedNodeNotDrained(t *testing.T) {
	state, agents, devices := setupTriangle(t, 30*time.Millisecond, 20*time.Millisecond)
	addr0 := state.Networks[0].Nodes[0].Address
	addr2 := state.Networks[0].Nodes[2].Address

	// Revoke agent 2: edge must close immediately without draining.
	state.Revision++
	state.Agents[2].Revoked = true
	snap0, err := routing.Compile(state, state.Agents[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := agents[0].Apply(context.Background(), snap0); err != nil {
		t.Fatal(err)
	}

	// Send packets from node 2 (still un-updated) toward node 0; none may be delivered.
	for seq := uint16(1); seq <= 5; seq++ {
		devices[2].in <- makeICMPEcho(addr2, addr0, 0x2222, seq, 8)
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case pkt := <-devices[0].out:
		t.Fatalf("revoked peer packet was delivered to node 0 (len=%d)", len(pkt))
	case <-time.After(150 * time.Millisecond):
	}
}

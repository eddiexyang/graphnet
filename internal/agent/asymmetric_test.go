package agent

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// asymmetricPaths makes A-B-E-C and A-D-C cost 30 each. Equal-cost routes
// pick the lowest first hop of their own source, so A reaches C through B
// and C reaches A through D: the two directions of one connection take
// different paths without any route change.
func asymmetricPaths(transports func(edge int) model.Transport) func(*model.State) {
	return func(s *model.State) {
		n := &s.Networks[0]
		var edges []model.Edge
		for i, e := range [][3]int{{0, 1, 10}, {1, 4, 10}, {4, 2, 10}, {0, 3, 15}, {3, 2, 15}} {
			edges = append(edges, model.Edge{ID: testutil.ID(60 + i), A: n.Nodes[e[0]].ID, B: n.Nodes[e[1]].ID, Weight: uint32(e[2]), Enabled: true, Transports: []model.Transport{transports(i)}, Methods: model.ConnectionMethods{IPv4Direct: true}})
		}
		n.Edges = edges
	}
}

// A connection whose two directions take different paths works, over TCP
// Links, where it crosses as a stream, and over UDP Links, where it crosses
// as packets.
func TestTCPOnAsymmetricEqualCostPaths(t *testing.T) {
	for _, carrier := range []model.Transport{model.TCP, model.UDP} {
		t.Run(string(carrier), func(t *testing.T) {
			agents, devices, state := graphAgents(t, carrier, streamOptions{}, 5, 0, asymmetricPaths(func(int) model.Transport { return carrier }))
			n := state.Networks[0]
			// Each Agent's next hops toward A and C as they change.
			var history []string
			var historyMu sync.Mutex
			sampled := make(chan struct{})
			stop := make(chan struct{})
			go func() {
				defer close(sampled)
				last := make([]string, len(agents))
				start := time.Now()
				for {
					for i, agent := range agents {
						toA, _, _ := agent.state.Load().router.NextHop(n.ID, n.Nodes[0].Address)
						toC, _, _ := agent.state.Load().router.NextHop(n.ID, n.Nodes[2].Address)
						if now := fmt.Sprintf("A via %s, C via %s", toA, toC); now != last[i] {
							last[i] = now
							historyMu.Lock()
							history = append(history, fmt.Sprintf("%5dms agent %d: %s", time.Since(start).Milliseconds(), i, now))
							historyMu.Unlock()
						}
					}
					select {
					case <-stop:
						return
					case <-time.After(50 * time.Millisecond):
					}
				}
			}()
			t.Cleanup(func() {
				close(stop)
				<-sampled
				if !t.Failed() {
					return
				}
				for _, line := range history {
					t.Log(line)
				}
				// Where each Agent sends toward A and C, and what its Links
				// carried and dropped.
				for i, agent := range agents {
					toA, _, _ := agent.state.Load().router.NextHop(n.ID, n.Nodes[0].Address)
					toC, _, _ := agent.state.Load().router.NextHop(n.ID, n.Nodes[2].Address)
					t.Logf("agent %d: toward A %s, toward C %s, counters %v, link state %v", i, toA, toC, agent.Counters(), agent.linkState.Report().Counters)
					for _, status := range agent.Report() {
						t.Logf("  edge %s %s %s active=%v healthy=%v loss=%.2f rx=%d tx=%d dropped=%d", status.EdgeID, status.Remote, status.Transport, status.Active, status.Healthy, status.Loss, status.RXBytes, status.TXBytes, status.Dropped)
					}
				}
			})
			// Link-state routes settle after the Links come up.
			waitFor(t, 10*time.Second, "A to reach C through B and C to reach A through D", func() bool {
				forward, _, _ := agents[0].state.Load().router.NextHop(n.ID, n.Nodes[2].Address)
				back, _, _ := agents[2].state.Load().router.NextHop(n.ID, n.Nodes[0].Address)
				return forward == n.Nodes[1].ID && back == n.Nodes[3].ID
			})
			transferApplication(t, devices[0], devices[2], n.Nodes[2].Address)
		})
	}
}

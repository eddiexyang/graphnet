package edge

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

type memoryChannel struct {
	id            string
	local, remote *net.UDPAddr
	created       time.Time
	ctx           context.Context
	cancel        context.CancelFunc
	in            chan []byte
	peer          *memoryChannel
	dropACK       *atomic.Bool
	delay         time.Duration
}

func (c *memoryChannel) ID() string           { return c.id }
func (c *memoryChannel) Created() time.Time   { return c.created }
func (c *memoryChannel) NeedsRekey() bool     { return false }
func (c *memoryChannel) LocalAddr() net.Addr  { return c.local }
func (c *memoryChannel) RemoteAddr() net.Addr { return c.remote }
func (c *memoryChannel) Close() error         { c.cancel(); return nil }
func (c *memoryChannel) Send(ctx context.Context, raw []byte) error {
	// Lose the first retirement ACK, after the follower has closed the loser.
	if raw[0] == 10 && c.dropACK.CompareAndSwap(false, true) {
		return nil
	}
	if raw[0] == 3 {
		// Delay pongs in flight, not in the sender: sleeping here would also
		// hold this side's own pings behind them, adding several milliseconds
		// of noise to RTT samples that differ by 1 ms between paths.
		raw = bytes.Clone(raw)
		go func() {
			time.Sleep(c.delay)
			select {
			case <-c.peer.ctx.Done():
			case c.peer.in <- raw:
			}
		}()
		return nil
	}
	select {
	case <-c.peer.ctx.Done():
		return nil // UDP has no remote-close notification.
	case <-ctx.Done():
		return ctx.Err()
	case c.peer.in <- bytes.Clone(raw):
		return nil
	}
}
func (c *memoryChannel) ReceiveOwnedBatch(ctx context.Context) ([]*packetbuf.Buffer, error) {
	return ownedBatch(c.Receive(ctx))
}
func (c *memoryChannel) Receive(ctx context.Context) ([]byte, error) {
	select {
	case <-c.ctx.Done():
		return nil, net.ErrClosed
	case <-ctx.Done():
		return nil, ctx.Err()
	case raw := <-c.in:
		return raw, nil
	}
}

// Real Link workers and coordinated selection, but only in-memory datagrams and
// a virtual clock: no sockets, deployments, or wall-clock timeout waits.
func TestDuplicatePathLifecycle(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		id := func(n int) model.ID { return model.ID(fmt.Sprintf("%032x", n)) }
		edges := [2]*Edge{}
		for i := range edges {
			g := &Edge{ctx: ctx, links: map[string]*link.Link{}, suppressed: map[string]string{}, retiring: map[string]*retirement{}, keepers: map[link.Path]string{}}
			g.policy.Store(&policy{self: id(i + 1), peer: model.Peer{Node: model.Node{ID: id(2 - i)}}})
			g.selector = link.NewSelector(id(i+1), id(2-i), "")
			edges[i] = g
		}
		var dropped atomic.Bool
		all := []*link.Link{}
		defer func() {
			for _, l := range all {
				l.Close()
			}
		}()
		add := func(n int, a, b string, transport model.Transport, exchange bool) [2]*memoryChannel {
			session := fmt.Sprintf("%064x", n)
			channels := [2]*memoryChannel{}
			for i, remote := range []string{b, a} {
				address, err := net.ResolveUDPAddr("udp", remote)
				if err != nil {
					t.Fatal(err)
				}
				cctx, stop := context.WithCancel(ctx)
				delay := 10 * time.Millisecond
				if n == 1 {
					delay = 6 * time.Millisecond
				}
				if n == 3 {
					delay = 5 * time.Millisecond
				}
				channels[i] = &memoryChannel{id: session, local: &net.UDPAddr{IP: net.IPv4zero, Port: 24752}, remote: address, created: time.Now(), ctx: cctx, cancel: stop, in: make(chan []byte, 256), dropACK: &dropped, delay: delay}
			}
			channels[0].peer, channels[1].peer = channels[1], channels[0]
			candidate := string(id(n + 100))
			if n == 7 {
				candidate = string(id(101))
			} // Rekey the original candidate.
			for i, c := range channels {
				l, err := link.New(ctx, c, link.Info{NetworkID: id(3), EdgeID: id(4), PeerID: id(2 - i), CandidateID: candidate, Transport: transport}, testHeaders{}, link.Options{PathExchange: exchange && i == 1, Heartbeat: 100 * time.Millisecond, Timeout: 500 * time.Millisecond})
				if err != nil {
					t.Fatal(err)
				}
				all = append(all, l)
				edges[i].links[session] = l
				edges[i].selector.Add(l)
			}
			return channels
		}
		run := func(ticks int) {
			for range ticks {
				synctest.Wait()
				for _, g := range edges {
					for id, l := range g.links {
						select {
						case <-l.Done():
							g.selector.Remove(id)
							delete(g.links, id)
							continue
						default:
						}
						drain := true
						for drain {
							select {
							case m := <-l.Selections():
								g.selector.HandleSelection(l, m)
							case m := <-l.Retirements():
								g.handleRetirement(l, m)
							default:
								drain = false
							}
						}
					}
					g.selector.Tick()
					g.deduplicate()
					g.retireSessions()
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
		original := add(1, "192.0.2.1:10001", "198.51.100.1:24752", model.UDP, true)
		run(15)
		add(2, "192.0.2.1:10002", "198.51.100.1:24753", model.UDP, true)
		add(3, "192.0.2.2:10001", "198.51.100.1:24752", model.UDP, true)
		add(4, "192.0.2.1:10001", "198.51.100.2:24752", model.UDP, true)
		add(5, "192.0.2.1:10001", "198.51.100.1:24752", model.TCP, true)
		// Legacy peers without path exchange must remain usable, without guessing.
		add(6, "192.0.2.1:10003", "198.51.100.1:24754", model.UDP, false)
		run(80)
		if !dropped.Load() {
			t.Fatal("retirement protocol was not exercised")
		}
		for _, g := range edges {
			if len(g.links) != 5 {
				t.Fatalf("retained %d sessions, want 5", len(g.links))
			}
			if g.links[fmt.Sprintf("%064x", 2)] != nil {
				t.Fatal("port-only duplicate survived")
			}
			if !g.candidateConnectedLocked(string(id(102))) {
				t.Fatal("suppressed candidate would redial")
			}
			active := ""
			for _, report := range g.selector.Report() {
				if report.Active {
					active = report.LinkID
				}
			}
			// A healthy path is kept whatever the RTT of the others.
			if active != fmt.Sprintf("%064x", 1) {
				t.Fatalf("left the healthy first path for %q after a 1 ms lower RTT", active)
			}
		}
		// Even an authenticated retirement request cannot remove a different path.
		edges[1].handleRetirement(edges[1].links[original[1].id], link.Retirement{ID: fmt.Sprintf("%064x", 3)})
		if edges[1].retiring[fmt.Sprintf("%064x", 3)] != nil {
			t.Fatal("different IP path retired")
		}
		// Rekey replaces the keeper and carries candidate suppression forward.
		for _, c := range original {
			c.created = time.Now().Add(-51 * time.Minute)
		}
		renewed := add(7, "192.0.2.1:10004", "198.51.100.1:24755", model.UDP, true)
		run(60)
		for _, g := range edges {
			if g.links[original[0].id] != nil || g.links[renewed[0].id] == nil || g.suppressed[string(id(102))] != renewed[0].id {
				t.Fatalf("renewal failed: node=%s old=%v new=%v alias=%s retiring=%v", g.policy.Load().self, g.links[original[0].id] != nil, g.links[renewed[0].id] != nil, g.suppressed[string(id(102))], g.retiring)
			}
		}
		// A failed keeper releases aliases, permitting both dialing directions again.
		for _, g := range edges {
			g.links[renewed[0].id].Close()
		}
		run(15)
		for _, g := range edges {
			if g.candidateConnectedLocked(string(id(102))) {
				t.Fatal("failed keeper suppressed reconnection")
			}
		}
	})
}

func (c *memoryChannel) ReceiveWindow() (int, bool)          { return 0, false }
func (c *memoryChannel) RenewalDue(after time.Duration) bool { return time.Since(c.Created()) >= after }

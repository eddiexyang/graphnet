package edge_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/edge"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// recorder keeps the events a Manager records.
type recorder struct {
	mu     sync.Mutex
	events []model.AgentEvent
}

func (r *recorder) add(e model.AgentEvent) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}

func (r *recorder) has(kind, reason string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.ContainsFunc(r.events, func(e model.AgentEvent) bool { return e.Kind == kind && (reason == "" || e.Reason == reason) })
}

// observedPair runs Managers A, which listens, and B, which dials it on
// transport; change adjusts B's view of the network, and stranger makes A
// not know B's key.
func observedPair(t *testing.T, seed byte, transport model.Transport, change func(*model.NetworkConfig), stranger bool) (a, b *edge.Manager, ra, rb *recorder) {
	t.Helper()
	ra, rb = &recorder{}, &recorder{}
	a, b, snapshots := managerPair(t, seed, edge.Options{Record: ra.add}, edge.Options{Record: rb.add})
	snapA, snapB := snapshots(1, transport, change, stranger)
	if err := a.Apply(snapA); err != nil {
		t.Fatal(err)
	}
	if err := b.Apply(snapB); err != nil {
		t.Fatal(err)
	}
	return a, b, ra, rb
}

// managerPair runs Managers A, which listens, and B, which dials it. Its
// snapshots are A's and B's at revision with an Edge on transport; change
// adjusts B's view of the network, and stranger makes A not know B's key.
func managerPair(t *testing.T, seed byte, optionsA, optionsB edge.Options) (a, b *edge.Manager, snapshots func(revision uint64, transport model.Transport, change func(*model.NetworkConfig), stranger bool) (model.Snapshot, model.Snapshot)) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var seedA, seedB, seedC [ed25519.SeedSize]byte
	seedA[0], seedB[0], seedC[0] = seed, seed+1, seed+2
	keyA, keyB := ed25519.NewKeyFromSeed(seedA[:]), ed25519.NewKeyFromSeed(seedB[:])
	receive := func(_ context.Context, _ model.ID, owners []*packetbuf.Buffer) error {
		packetbuf.ReleaseAll(owners)
		return nil
	}
	a, err := edge.New(ctx, keyA, "127.0.0.1", 0, receive, noHeaders{}, optionsA)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	b, err = edge.New(ctx, keyB, "127.0.0.1", 0, receive, noHeaders{}, optionsB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.Close() })
	netID, agentA, agentB, nodeA, nodeB := testutil.ID(1), testutil.ID(11), testutil.ID(12), testutil.ID(10), testutil.ID(20)
	addrA, addrB := netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("10.42.0.2")
	directory := []model.Destination{{NodeID: nodeA, Address: addrA, Index: 1}, {NodeID: nodeB, Address: addrB, Index: 2}}
	nA, nB := model.Node{ID: nodeA, AgentID: agentA, Name: "A", Address: addrA, Index: 1}, model.Node{ID: nodeB, AgentID: agentB, Name: "B", Address: addrB, Index: 2}
	snapshots = func(revision uint64, transport model.Transport, change func(*model.NetworkConfig), stranger bool) (model.Snapshot, model.Snapshot) {
		endpoints := []model.Endpoint{{ID: testutil.ID(41), Transport: transport, Source: model.Manual, URL: fmt.Sprintf("%s://127.0.0.1:%d", transport, a.Port())}}
		configured := model.Edge{ID: testutil.ID(30), A: nodeA, B: nodeB, Weight: 10, Enabled: true, Transports: []model.Transport{transport}, Methods: model.ConnectionMethods{IPv4Direct: true}}
		network := func(self, peer model.Node, key ed25519.PublicKey, peerEndpoints []model.Endpoint) model.NetworkConfig {
			return model.NetworkConfig{ID: netID, Name: "net", CIDR: netip.MustParsePrefix("10.42.0.0/24"), MTU: 1280, Cipher: model.ChaCha20Poly1305, FailoverTime: 4000, Directory: directory, Self: self, Peers: []model.Peer{{Edge: configured, Node: peer, PublicKey: key, Endpoints: peerEndpoints}}}
		}
		knownB := keyB.Public().(ed25519.PublicKey)
		if stranger {
			knownB = ed25519.NewKeyFromSeed(seedC[:]).Public().(ed25519.PublicKey)
		}
		viewB := network(nB, nA, keyA.Public().(ed25519.PublicKey), endpoints)
		if change != nil {
			change(&viewB)
		}
		return model.Snapshot{Schema: model.SchemaVersion, Revision: revision, AgentID: agentA, ListenPort: a.Port(), Endpoints: endpoints, Networks: []model.NetworkConfig{network(nA, nB, knownB, nil)}},
			model.Snapshot{Schema: model.SchemaVersion, Revision: revision, AgentID: agentB, ListenPort: b.Port(), Networks: []model.NetworkConfig{viewB}}
	}
	return a, b, snapshots
}

func waitUntil(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A Link up on both ends reports itself selected with when it was, and
// records its coming up and being selected.
func TestReportStatesAndEvents(t *testing.T) {
	for i, transport := range []model.Transport{model.UDP, model.TCP, model.QUIC} {
		t.Run(string(transport), func(t *testing.T) {
			a, b, ra, rb := observedPair(t, byte(40+4*i), transport, nil, false)
			for _, m := range []*edge.Manager{a, b} {
				waitUntil(t, "no selected Link", func() bool {
					for _, l := range m.Report() {
						if l.State == model.LinkSelected && l.Active && !l.Since.IsZero() && l.Reason == (model.LinkReason{}) {
							return true
						}
					}
					return false
				})
			}
			for _, r := range []*recorder{ra, rb} {
				if !r.has(model.EventLinkUp, "") || !r.has(model.EventLinkSelected, "") || r.has(model.EventHandshakeFailed, "") {
					t.Fatalf("events %+v", r.events)
				}
			}
			if a.Counters()["handshake_failed_unknown_peer"] != 0 {
				t.Fatal("a handshake failure was counted")
			}
		})
	}
}

// A refused handshake is counted and recorded by its reason on the side that
// refused it, and by the dialer as refused, or as a timeout when the
// refusal is silent.
func TestHandshakeFailuresByReason(t *testing.T) {
	for i, c := range []struct {
		name      string
		transport model.Transport
		change    func(*model.NetworkConfig)
		stranger  bool
		reason    string
	}{
		{"unknown peer", model.TCP, nil, true, "unknown_peer"},
		{"unknown peer on QUIC", model.QUIC, nil, true, "unknown_peer"},
		{"key exchange", model.TCP, func(n *model.NetworkConfig) { n.KeyExchange = model.KEXX25519MLKEM768 }, false, "kex_mismatch"},
		{"key exchange on QUIC", model.QUIC, func(n *model.NetworkConfig) { n.KeyExchange = model.KEXX25519MLKEM768 }, false, "kex_mismatch"},
		{"suite", model.UDP, func(n *model.NetworkConfig) { n.Cipher = model.AES256GCM }, false, "suite_mismatch"},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b, ra, _ := observedPair(t, byte(60+4*i), c.transport, c.change, c.stranger)
			waitUntil(t, "the refusal was not counted", func() bool { return a.Counters()["handshake_failed_"+c.reason] > 0 })
			if !ra.has(model.EventHandshakeFailed, c.reason) {
				t.Fatalf("events %+v", ra.events)
			}
			if c.reason != "suite_mismatch" {
				waitUntil(t, "the dialer counted no failure", func() bool {
					return b.Counters()["handshake_failed_timeout"]+b.Counters()["handshake_failed_refused"] > 0
				})
			}
		})
	}
}

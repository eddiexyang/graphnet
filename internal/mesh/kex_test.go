package mesh_test

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/mesh"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

func TestLiveKeyExchangeRotation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var seedA, seedB [ed25519.SeedSize]byte
	seedA[0], seedB[0] = 31, 32
	keyA, keyB := ed25519.NewKeyFromSeed(seedA[:]), ed25519.NewKeyFromSeed(seedB[:])
	nop := func(_ context.Context, _ model.ID, owners []*packetbuf.Buffer) error {
		packetbuf.ReleaseAll(owners)
		return nil
	}

	meshA, err := mesh.NewWithOptions(ctx, keyA, "127.0.0.1", 0, nop, noHeaders{}, mesh.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer meshA.Close()

	meshB, err := mesh.NewWithOptions(ctx, keyB, "127.0.0.1", 0, nop, noHeaders{}, mesh.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer meshB.Close()

	netID := testutil.ID(1)
	agentA, agentB := testutil.ID(11), testutil.ID(12)
	nodeA, nodeB := testutil.ID(10), testutil.ID(20)
	edgeID := testutil.ID(30)
	epsA := []model.Endpoint{
		{ID: testutil.ID(40), Transport: model.TCP, Source: model.Manual, URL: fmt.Sprintf("tcp://127.0.0.1:%d", meshA.Port())},
	}
	edge := model.Edge{
		ID:         edgeID,
		A:          nodeA,
		B:          nodeB,
		Weight:     10,
		Enabled:    true,
		Transports: []model.Transport{model.TCP},
		Methods:    model.ConnectionMethods{IPv4Direct: true},
	}
	addrA, addrB := netip.MustParseAddr("10.42.0.1"), netip.MustParseAddr("10.42.0.2")
	dir := []model.Destination{
		{NodeID: nodeA, Address: addrA, Index: 1},
		{NodeID: nodeB, Address: addrB, Client: true, Index: 2},
	}

	makeSnapA := func(rev uint64, kex model.KeyExchange) model.Snapshot {
		return model.Snapshot{
			Schema:     model.SchemaVersion,
			Revision:   rev,
			AgentID:    agentA,
			ListenPort: meshA.Port(),
			Endpoints:  epsA,
			Networks: []model.NetworkConfig{{
				ID:          netID,
				Name:        "net",
				CIDR:        netip.MustParsePrefix("10.42.0.0/24"),
				MTU:         1280,
				KeyExchange: kex,
				Cipher:      model.AES128GCM,
				Directory:   dir,
				Self:        model.Node{ID: nodeA, AgentID: agentA, Name: "A", Address: addrA, Index: 1},
				Peers: []model.Peer{{
					Edge:      edge,
					Node:      model.Node{ID: nodeB, AgentID: agentB, Name: "B", Address: addrB, Client: true, Index: 2},
					PublicKey: keyB.Public().(ed25519.PublicKey),
				}},
			}},
		}
	}
	makeSnapB := func(rev uint64, kex model.KeyExchange) model.Snapshot {
		return model.Snapshot{
			Schema:     model.SchemaVersion,
			Revision:   rev,
			AgentID:    agentB,
			ListenPort: meshB.Port(),
			Networks: []model.NetworkConfig{{
				ID:          netID,
				Name:        "net",
				CIDR:        netip.MustParsePrefix("10.42.0.0/24"),
				MTU:         1280,
				KeyExchange: kex,
				Cipher:      model.AES128GCM,
				Directory:   dir,
				Self:        model.Node{ID: nodeB, AgentID: agentB, Name: "B", Address: addrB, Client: true, Index: 2},
				Peers: []model.Peer{{
					Edge:      edge,
					Node:      model.Node{ID: nodeA, AgentID: agentA, Name: "A", Address: addrA, Index: 1},
					PublicKey: keyA.Public().(ed25519.PublicKey),
					Endpoints: epsA,
				}},
			}},
		}
	}

	waitActiveLinkID := func(m *mesh.Mesh, prevID string) string {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			for _, st := range m.Report() {
				if st.Active && st.LinkID != "" && st.LinkID != prevID {
					return st.LinkID
				}
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for new active link (previous=%q), report=%+v", prevID, m.Report())
		return ""
	}

	var prevLink string
	for i, kex := range []model.KeyExchange{model.KEXX25519, model.KEXX25519MLKEM768, model.KEXMLKEM1024} {
		rev := uint64(i + 1)
		if err := meshA.Apply(makeSnapA(rev, kex)); err != nil {
			t.Fatalf("apply A %s: %v", kex, err)
		}
		if err := meshB.Apply(makeSnapB(rev, kex)); err != nil {
			t.Fatalf("apply B %s: %v", kex, err)
		}
		prevLink = waitActiveLinkID(meshB, prevLink)
	}
}

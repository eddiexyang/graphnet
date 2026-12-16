package agent

import (
	"reflect"
	"testing"

	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

func TestDiscoveryRevisionKeepsLiveRoutes(t *testing.T) {
	s := testutil.Topology()
	snap, err := routing.Compile(s, s.Agents[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	up := map[routing.EdgeKey]bool{}
	for _, e := range s.Networks[0].Edges[1:] {
		up[routing.EdgeKey{Network: s.Networks[0].ID, Edge: e.ID}] = true
	}
	live := routing.LiveRoutes(s, snap, up)
	next := snap.Clone()
	next.Revision++
	next.Endpoints[0].URL = "udp://192.0.2.100:24752"
	got := carryLiveRoutes(next, &live)
	if err := got.Validate(snap.AgentID); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Networks[0].Routes, live.Networks[0].Routes) {
		t.Fatal("discovery update reinstated a failed static path")
	}
	if !reflect.DeepEqual(got.Networks[0].Peers, next.Networks[0].Peers) || got.Revision != next.Revision {
		t.Fatal("configuration update lost")
	}
	// All routes withdrawn must stay withdrawn, even at a later revision.
	empty := routing.LiveRoutes(s, snap, nil)
	if len(carryLiveRoutes(next, &empty).Networks[0].Routes) != 0 {
		t.Fatal("withdrawn routes resurrected")
	}
	// Removing an admitted next hop must not retain an invalid forwarding table.
	next.Networks[0].Peers = nil
	got = carryLiveRoutes(next, &live)
	if len(got.Networks[0].Routes) != 0 {
		t.Fatal("removed peers retained as next hops")
	}
	if err := got.Validate(snap.AgentID); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(snap.Networks[0].Routes, next.Networks[0].Routes) {
		t.Fatal("mutated input routes")
	}

	// Deleting one leaf destination preserves live routes to remaining destinations.
	partial := snap.Clone()
	partial.Revision++
	removedDest := partial.Networks[0].Directory[len(partial.Networks[0].Directory)-1].NodeID
	partial.Networks[0].Directory = partial.Networks[0].Directory[:len(partial.Networks[0].Directory)-1]
	var keptPeers []int
	for i, p := range partial.Networks[0].Peers {
		if p.Node.ID != removedDest {
			keptPeers = append(keptPeers, i)
		}
	}
	filteredPeers := partial.Networks[0].Peers[:0]
	for _, idx := range keptPeers {
		filteredPeers = append(filteredPeers, partial.Networks[0].Peers[idx])
	}
	partial.Networks[0].Peers = filteredPeers
	filteredTop := partial.Networks[0].Topology[:0]
	for _, e := range partial.Networks[0].Topology {
		if e.A != removedDest && e.B != removedDest {
			filteredTop = append(filteredTop, e)
		}
	}
	partial.Networks[0].Topology = filteredTop
	got = carryLiveRoutes(partial, &live)
	if err := got.Validate(snap.AgentID); err != nil {
		t.Fatal("partial deletion produced invalid snapshot:", err)
	}
	if len(got.Networks[0].Routes) == 0 {
		t.Fatal("deleting one destination wiped all unrelated live routes")
	}
}

func TestCarryLiveRoutesDoesNotReplaceDisabledHopWithStaticRoute(t *testing.T) {
	s := testutil.Topology()
	snap, err := routing.Compile(s, s.Agents[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	// Only A-B is live. The configured path A-D-C-B has never been up.
	n := &s.Networks[0]
	up := map[routing.EdgeKey]bool{{Network: n.ID, Edge: n.Edges[0].ID}: true}
	live := routing.LiveRoutes(s, snap, up)
	dest := n.Nodes[1].ID
	if len(live.Networks[0].Routes) != 1 || live.Networks[0].Routes[0].NextHop != dest {
		t.Fatal("expected a single live route over A-B")
	}
	n.Edges[0].Enabled = false
	s.Revision++
	next, err := routing.Compile(s, snap.AgentID)
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range next.Networks[0].Routes {
		if route.Destination == dest && route.NextHop == n.Nodes[3].ID {
			got := carryLiveRoutes(next, &live)
			if len(got.Networks[0].Routes) != 0 {
				t.Fatal("disabled live hop was replaced with an unverified static route")
			}
			return
		}
	}
	t.Fatal("expected a static route to B via D")
}

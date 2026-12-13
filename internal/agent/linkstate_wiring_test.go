package agent

import (
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/linkstate"
	"github.com/eddiexyang/graphnet/internal/model"
)

type wiringSim struct {
	t        *testing.T
	now      time.Time
	networks []model.NetworkConfig
	damper   *linkstate.EdgeDamper
	client   *linkstate.ClientDamper
	links    map[model.ID]model.LinkStatus // edge -> Link
	up, fall map[model.ID]map[model.ID]bool
}

const wiringNet = model.ID("n")

// newWiringSim configures one network in which self, a client or not, has
// an edge named after each peer.
func newWiringSim(t *testing.T, selfClient bool, peers map[model.ID]bool) *wiringSim {
	n := model.NetworkConfig{ID: wiringNet, FailoverTime: 2000, Self: model.Node{ID: "self", Client: selfClient}}
	for id, client := range peers {
		n.Peers = append(n.Peers, model.Peer{Node: model.Node{ID: id, Client: client}, Edge: model.Edge{ID: id}})
	}
	s := &wiringSim{t: t, now: time.Unix(1000, 0), networks: []model.NetworkConfig{n}, damper: linkstate.NewEdgeDamper(nil), client: linkstate.NewClientDamper(nil), links: map[model.ID]model.LinkStatus{}}
	for id := range peers {
		s.links[id] = model.LinkStatus{NetworkID: wiringNet, EdgeID: id, Healthy: true, Active: true}
	}
	s.sample()
	return s
}

func (s *wiringSim) sample() {
	var links []model.LinkStatus
	for id, l := range s.links {
		if l.Healthy {
			l.Received = s.now // a healthy Link keeps receiving
			s.links[id] = l
		}
		links = append(links, l)
	}
	s.up, s.fall = localEdges(links, s.networks, s.damper, s.client, s.now)
}

func (s *wiringSim) run(d time.Duration) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(100 * time.Millisecond)
		s.sample()
	}
}

// set makes edge's Link healthy, held open after failing, or gone.
func (s *wiringSim) set(edge model.ID, healthy, held bool) {
	l := s.links[edge]
	l.Healthy, l.Unhealthy, l.Active = healthy, !healthy && held, healthy || held
	s.links[edge] = l
	s.sample()
}

func (s *wiringSim) outage(edge model.ID, d time.Duration) {
	s.set(edge, false, false)
	s.run(d)
	s.set(edge, true, false)
}

func (s *wiringSim) expect(edge model.ID, up, fall bool) {
	s.t.Helper()
	if s.up[wiringNet][edge] != up || s.fall[wiringNet][edge] != fall {
		s.t.Fatalf("%s: up %v fallback %v, want %v %v", edge, s.up[wiringNet][edge], s.fall[wiringNet][edge], up, fall)
	}
}

// An Agent damps its edges to Agents but reports its edges to clients as
// their Links are.
func TestLocalEdgesAgentDampsOnlyAgentEdges(t *testing.T) {
	s := newWiringSim(t, false, map[model.ID]bool{"agent": false, "client": true})
	s.outage("agent", 3*time.Second)
	s.outage("client", 3*time.Second)
	s.expect("agent", false, true) // held: a fallback
	s.expect("client", true, false)

	// A failed Link to the client withdraws the edge at once; one held open
	// is a fallback.
	s.set("client", false, false)
	s.expect("client", false, false)
	s.set("client", false, true)
	s.expect("client", false, true)
	s.set("client", true, false)
	s.expect("client", true, false)
	if held := s.damper.Held(s.now); len(held) != 1 || held[0].Edge != "agent" {
		t.Fatalf("held = %+v", held)
	}
}

// A client fails over at once and damps an edge that keeps failing on its
// own; its own network failing damps nothing.
func TestLocalEdgesClientDampsItsEdges(t *testing.T) {
	s := newWiringSim(t, true, map[model.ID]bool{"a": false, "b": false})
	s.set("a", false, false)
	s.expect("a", false, false)
	s.expect("b", true, false)
	s.run(2 * time.Second)
	s.set("a", true, false)
	s.expect("a", true, false) // one event damps nothing
	s.outage("a", 2*time.Second)
	s.expect("a", false, true) // damped: a fallback
	s.expect("b", true, false)
	if held := s.client.Held(s.now); len(held) != 1 || held[0].Edge != "a" {
		t.Fatalf("held = %+v", held)
	}
	s.run(30 * time.Second)
	s.expect("a", true, false)

	// Both fail together, repeatedly: neither is to blame.
	for range 5 {
		s.set("a", false, false)
		s.set("b", false, false)
		s.run(5 * time.Second)
		s.set("b", true, false)
		s.set("a", true, false)
		s.run(time.Second)
	}
	s.expect("a", true, false)
	s.expect("b", true, false)
}

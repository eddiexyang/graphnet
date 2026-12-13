package agent

import (
	"time"

	"github.com/eddiexyang/graphnet/internal/edge"
	"github.com/eddiexyang/graphnet/internal/linkstate"
	"github.com/eddiexyang/graphnet/internal/model"
)

// newLinkState routes from advertisements exchanged with neighbours, so
// forwarding keeps converging whether or not the controller is reachable.
func (r *DataPlane) newLinkState() *linkstate.Engine {
	r.damper = linkstate.NewEdgeDamper(r.events.Add)
	r.clientDamper = linkstate.NewClientDamper(r.events.Add)
	return linkstate.New(linkstate.Callbacks{
		Identity: r.identity,
		Send: func(network, peer model.ID, raw []byte) bool {
			state := r.state.Load()
			return state != nil && state.edges.SendLinkState(network, peer, raw)
		},
		Local: func() (map[model.ID]map[model.ID]bool, map[model.ID]map[model.ID]bool) {
			state := r.state.Load()
			if state == nil {
				return localEdges(nil, nil, r.damper, r.clientDamper, time.Now())
			}
			return localEdges(state.edges.Report(), state.snapshot.Networks, r.damper, r.clientDamper, time.Now())
		},
		Apply: r.ApplyRoutes,
	})
}

func (r *DataPlane) linkStateHandler() edge.LinkStateHandler {
	return edge.LinkStateHandler{
		Ready: r.linkState.PeerReady,
		Receive: func(network, peer model.ID, raw []byte) {
			_ = r.linkState.Receive(network, peer, raw)
		},
		LinkFailed: r.linkState.Kick,
	}
}

// LocalRouting reports whether this configuration is routed from
// link-state; controller route updates are then ignored.
func (r *DataPlane) LocalRouting() bool {
	state := r.state.Load()
	return state != nil && linkstate.Active(state.snapshot)
}

// LinkState returns the engine's state for the status command.
func (r *DataPlane) LinkState() linkstate.View {
	v := r.linkState.View()
	now := time.Now()
	v.Held = r.heldEdges(now)
	v.ClientEdges = r.clientDamper.Views(now)
	return v
}

// LinkStateReport is reported to the controller while routing locally.
func (r *DataPlane) LinkStateReport() *model.LinkStateReport {
	if !r.LocalRouting() {
		return nil
	}
	report := r.linkState.Report()
	return &report
}

// heldEdges lists the healthy edges either damper reports as fallbacks.
func (r *DataPlane) heldEdges(now time.Time) []linkstate.HeldEdge {
	return append(r.damper.Held(now), r.clientDamper.Held(now)...)
}

// localEdges returns the edges this node reports up, and those it reports as
// fallbacks: used only where no up edge reaches. An edge is up while it has
// a healthy Link, unless damping holds it; one whose only Link failed but is
// held open, or which damping holds, is a fallback.
//
// Edges between Agents are damped by the EdgeDamper. A client damps its own
// edges, as only it sees all of them and so can tell an edge at fault from
// its own network failing, by when each last received. An Agent reports its edges to clients as their
// Links are: it fails over when its Link to the client fails, and leaves
// telling a flapping edge to the client.
func localEdges(links []model.LinkStatus, networks []model.NetworkConfig, damper *linkstate.EdgeDamper, clientDamper *linkstate.ClientDamper, now time.Time) (up, fall map[model.ID]map[model.ID]bool) {
	healthy := map[model.ID]map[model.ID]bool{}
	fall = map[model.ID]map[model.ID]bool{}
	mark := func(m map[model.ID]map[model.ID]bool, network, edge model.ID) {
		if m[network] == nil {
			m[network] = map[model.ID]bool{}
		}
		m[network][edge] = true
	}
	received := map[[2]model.ID]time.Time{}
	for _, s := range links {
		switch {
		case s.Healthy:
			mark(healthy, s.NetworkID, s.EdgeID)
		case s.Active && s.Unhealthy:
			mark(fall, s.NetworkID, s.EdgeID)
		}
		if key := [2]model.ID{s.NetworkID, s.EdgeID}; s.Received.After(received[key]) {
			received[key] = s.Received
		}
	}
	grace := map[model.ID]time.Duration{}
	timing := map[model.ID]linkstate.ClientTiming{}
	agentEdges := map[model.ID]map[model.ID]bool{}
	clientEdges := map[model.ID]map[model.ID]bool{}
	toClients := map[model.ID]map[model.ID]bool{}
	for _, n := range networks {
		grace[n.ID] = model.FailoverDuration(n.FailoverTime)
		timing[n.ID] = linkstate.ClientTimingFor(model.FailoverDuration(n.FailoverTime))
		for _, p := range n.Peers {
			switch {
			case n.Self.Client:
				mark(clientEdges, n.ID, p.Edge.ID)
			case p.Node.Client:
				mark(toClients, n.ID, p.Edge.ID)
			default:
				mark(agentEdges, n.ID, p.Edge.ID)
			}
		}
	}
	of := func(edges map[model.ID]map[model.ID]bool) map[model.ID]map[model.ID]bool {
		out := map[model.ID]map[model.ID]bool{}
		for network, ids := range healthy {
			for edge := range ids {
				if edges[network][edge] {
					mark(out, network, edge)
				}
			}
		}
		return out
	}
	observe := func(edges map[model.ID]map[model.ID]bool) map[model.ID]map[model.ID]linkstate.EdgeObservation {
		out := map[model.ID]map[model.ID]linkstate.EdgeObservation{}
		for network, ids := range edges {
			out[network] = map[model.ID]linkstate.EdgeObservation{}
			for edge := range ids {
				out[network][edge] = linkstate.EdgeObservation{Healthy: healthy[network][edge], Received: received[[2]model.ID{network, edge}]}
			}
		}
		return out
	}
	up = map[model.ID]map[model.ID]bool{}
	for _, reported := range []map[model.ID]map[model.ID]bool{
		damper.Filter(of(agentEdges), agentEdges, grace, now),
		clientDamper.Filter(observe(clientEdges), timing, now),
		of(toClients),
	} {
		for network, ids := range reported {
			for edge := range ids {
				mark(up, network, edge)
			}
		}
	}
	for network, ids := range healthy {
		for edge := range ids {
			if !up[network][edge] {
				mark(fall, network, edge)
			}
		}
	}
	for network, ids := range fall {
		for edge := range ids {
			if up[network][edge] {
				delete(ids, edge)
			}
		}
	}
	return up, fall
}

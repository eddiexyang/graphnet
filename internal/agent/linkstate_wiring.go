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
	return linkstate.New(linkstate.Callbacks{
		Identity: r.identity,
		Send: func(network, peer model.ID, raw []byte) bool {
			state := r.state.Load()
			return state != nil && state.edges.SendLinkState(network, peer, raw)
		},
		// An edge is usable here while it has a healthy Link, the condition
		// the Agent also reports to the controller, unless damping holds it.
		Local: func() (map[model.ID]map[model.ID]bool, map[model.ID]map[model.ID]bool) {
			up := map[model.ID]map[model.ID]bool{}
			// An edge whose only Link failed but is held open, or which
			// damping keeps down, is a fallback: used only where no up
			// edge reaches.
			fall := map[model.ID]map[model.ID]bool{}
			mark := func(m map[model.ID]map[model.ID]bool, network, edge model.ID) {
				if m[network] == nil {
					m[network] = map[model.ID]bool{}
				}
				m[network][edge] = true
			}
			grace := map[model.ID]time.Duration{}
			configured := map[model.ID]map[model.ID]bool{}
			if state := r.state.Load(); state != nil {
				for _, s := range state.edges.Report() {
					switch {
					case s.Healthy:
						mark(up, s.NetworkID, s.EdgeID)
					case s.Active && s.Unhealthy:
						mark(fall, s.NetworkID, s.EdgeID)
					}
				}
				for _, n := range state.snapshot.Networks {
					grace[n.ID] = model.FailoverDuration(n.FailoverTime)
					for _, p := range n.Peers {
						mark(configured, n.ID, p.Edge.ID)
					}
				}
			}
			reported := r.damper.Filter(up, configured, grace, time.Now())
			for network, edges := range up {
				for edge := range edges {
					if !reported[network][edge] {
						mark(fall, network, edge)
					}
				}
			}
			for network, edges := range fall {
				for edge := range edges {
					if reported[network][edge] {
						delete(edges, edge)
					}
				}
			}
			return reported, fall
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
	v.Held = r.damper.Held(time.Now())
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

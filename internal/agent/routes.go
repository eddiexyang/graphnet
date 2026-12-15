package agent

import (
	"errors"
	"fmt"
	"reflect"

	"github.com/eddiexyang/graphnet/internal/linkstate"
	"github.com/eddiexyang/graphnet/internal/model"
)

// Keep the installed live paths across discovery/configuration revisions. A new
// config must never briefly reinstate a static route through a known-down edge.
func carryLiveRoutes(snapshot model.Snapshot, previous *model.RouteUpdate) model.Snapshot {
	if previous == nil {
		return snapshot
	}
	next := snapshot.Clone()
	old := map[model.ID][]model.Route{}
	for _, n := range previous.Networks {
		old[n.ID] = n.Routes
	}
	for i := range next.Networks {
		n := &next.Networks[i]
		directory := make(map[model.ID]bool, len(n.Directory))
		for _, d := range n.Directory {
			if d.NodeID != n.Self.ID {
				directory[d.NodeID] = true
			}
		}
		peers := make(map[model.ID]model.Peer, len(n.Peers))
		for _, p := range n.Peers {
			peers[p.Node.ID] = p
		}
		compiled := make(map[model.ID]model.Route, len(n.Routes))
		for _, r := range n.Routes {
			compiled[r.Destination] = r
		}
		maxCost := uint64(model.MaxNodes) * uint64(^uint32(0))
		seen := make(map[model.ID]bool, len(old[n.ID]))
		kept := make([]model.Route, 0, len(old[n.ID]))
		for _, r := range old[n.ID] {
			if !directory[r.Destination] || seen[r.Destination] || r.Cost > maxCost {
				continue
			}
			peer, ok := peers[r.NextHop]
			if !ok || r.Cost < uint64(peer.Edge.Weight) || (r.Destination == r.NextHop && r.Cost != uint64(peer.Edge.Weight)) {
				// The old next hop was disabled/removed or its direct weight
				// changed; fall back to the new snapshot's route for this
				// already-reachable destination so there is no ErrUnreachable
				// window before the next route update.
				if fallback, has := compiled[r.Destination]; has {
					if fp, fOK := peers[fallback.NextHop]; fOK && fallback.Cost >= uint64(fp.Edge.Weight) {
						seen[r.Destination] = true
						kept = append(kept, fallback)
					}
				}
				continue
			}
			var alts []model.ID
			prev := r.NextHop
			for _, alt := range r.Alternates {
				altPeer, ok := peers[alt]
				if ok && alt > prev && r.Cost >= uint64(altPeer.Edge.Weight) {
					alts = append(alts, alt)
					prev = alt
				}
			}
			r.Alternates = alts
			seen[r.Destination] = true
			kept = append(kept, r)
		}
		n.Routes = kept
		check := next
		check.Networks = []model.NetworkConfig{*n}
		if check.Validate(snapshot.AgentID) != nil {
			n.Routes = nil
		}
	}
	return next
}

func (r *DataPlane) ApplyRoutes(update model.RouteUpdate) error {
	r.applyMu.Lock()
	defer r.applyMu.Unlock()
	return r.applyRoutesLocked(update)
}

func (r *DataPlane) applyRoutesLocked(update model.RouteUpdate) error {
	state := r.state.Load()
	if r.closed || state == nil {
		return errors.New("runtime unavailable for route update")
	}
	if err := r.applyRoutesToStateLocked(state, update); err != nil {
		return err
	}
	r.routesChanged()
	return nil
}

func (r *DataPlane) applyRoutesToStateLocked(state *runtimeState, update model.RouteUpdate) error {
	if update.Revision < state.snapshot.Revision {
		return linkstate.ErrSuperseded
	}
	next, err := update.Apply(state.snapshot)
	if err != nil {
		return err
	}
	if err = state.router.Configure(next); err != nil {
		return err
	}
	r.recordRoutes(next)
	// Keep an owned copy for same-revision TUN repair; never recreate peer Links.
	owned := model.RouteUpdate{Revision: update.Revision, Networks: []model.NetworkRoutes{}}
	for _, n := range next.Networks {
		owned.Networks = append(owned.Networks, model.NetworkRoutes{ID: n.ID, Routes: n.Routes})
	}
	r.lastRoutes = &owned
	return nil
}

// recordRoutes records each network whose routes changed.
func (r *DataPlane) recordRoutes(next model.Snapshot) {
	previous := map[model.ID][]model.Route{}
	if r.lastRoutes != nil {
		for _, n := range r.lastRoutes.Networks {
			previous[n.ID] = n.Routes
		}
	}
	for _, n := range next.Networks {
		if !reflect.DeepEqual(previous[n.ID], n.Routes) {
			r.events.Add(model.AgentEvent{Kind: model.EventRoutes, NetworkID: n.ID, Reason: fmt.Sprintf("%d routes", len(n.Routes))})
		}
	}
}

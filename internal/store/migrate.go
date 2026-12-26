package store

import (
	"encoding/json"
	"slices"

	"github.com/eddiexyang/graphnet/internal/model"
)

// Former default MTUs; networks on one move to the current default.
const (
	schema1DefaultMTU = 1280
	schema2DefaultMTU = 1422
)

// migrate brings a stored state, decoded from raw, to the current schema.
func migrate(state *model.State, raw []byte) error {
	if state.Schema == 1 {
		dropRemoved(state)
		state.Schema = 2
	}
	if state.Schema == 2 {
		if err := migrateSchema2(state, raw); err != nil {
			return err
		}
		state.Schema = 3
	}
	dropQUIC(state)
	state.RetireRouteGateways()
	return nil
}

// migrateSchema2 renames failure_detection_ms to failover_time_ms, moves
// XChaCha20-Poly1305 networks to ChaCha20-Poly1305 and networks on the old
// default MTU to the new one.
func migrateSchema2(state *model.State, raw []byte) error {
	var old struct {
		Networks []struct {
			ID               model.ID `json:"id"`
			FailureDetection uint32   `json:"failure_detection_ms"`
			Cipher           string   `json:"cipher"`
		} `json:"networks"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		return err
	}
	for i := range state.Networks {
		n := &state.Networks[i]
		for _, o := range old.Networks {
			if o.ID != n.ID {
				continue
			}
			n.FailoverTime = o.FailureDetection
			if o.Cipher == "xchacha20-poly1305" {
				n.Cipher = model.ChaCha20Poly1305
			}
		}
		if n.MTU == schema2DefaultMTU {
			n.MTU = model.DefaultMTU
		}
	}
	return nil
}

// dropRemoved removes what GraphNet no longer carries from a stored state:
// gRPC endpoints and transports, and WireGuard nodes,
// which decode without an Agent, with their edges. A transport list left
// empty falls back to UDP, and an override left empty inherits.
func dropRemoved(state *model.State) {
	dropTransports(state, func(t model.Transport) bool { return !t.Valid() }, func(model.Network) []model.Transport {
		return []model.Transport{model.UDP}
	})
	for i := range state.Networks {
		n := &state.Networks[i]
		if n.MTU == schema1DefaultMTU {
			n.MTU = model.DefaultMTU
		}
		leaves := map[model.ID]bool{}
		n.Nodes = slices.DeleteFunc(n.Nodes, func(node model.Node) bool {
			leaves[node.ID] = node.AgentID == ""
			return leaves[node.ID]
		})
		n.Edges = slices.DeleteFunc(n.Edges, func(e model.Edge) bool { return leaves[e.A] || leaves[e.B] })
		if len(leaves) != len(n.Nodes) {
			n.PruneGroups()
		}
	}
}

// quic is the transport GraphNet carried before it carried TCP, UDP and
// WebSocket alone.
const quic model.Transport = "quic"

// dropQUIC removes QUIC from a stored state: its endpoints, and its place in
// every transport list. A list left empty takes its Network's default, and
// an override left empty inherits. A state without QUIC is left as it is.
func dropQUIC(state *model.State) {
	dropTransports(state, func(t model.Transport) bool { return t == quic }, model.Network.DefaultTransports)
}

// dropTransports removes the endpoints and transports removed reports from
// a state; a transport list left empty takes fallback's.
func dropTransports(state *model.State, removed func(model.Transport) bool, fallback func(model.Network) []model.Transport) {
	for i := range state.Agents {
		state.Agents[i].Endpoints = slices.DeleteFunc(state.Agents[i].Endpoints, func(e model.Endpoint) bool { return removed(e.Transport) })
	}
	for i := range state.Networks {
		n := &state.Networks[i]
		required := func(transports []model.Transport) []model.Transport {
			if !slices.ContainsFunc(transports, removed) {
				return transports
			}
			if transports = slices.DeleteFunc(transports, removed); len(transports) == 0 {
				transports = fallback(*n)
			}
			return transports
		}
		overrides := func(list []model.EdgeOverride) {
			for i := range list {
				if list[i].Transports = slices.DeleteFunc(list[i].Transports, removed); len(list[i].Transports) == 0 {
					list[i].Transports = nil
				}
			}
		}
		for j := range n.Edges {
			n.Edges[j].Transports = required(n.Edges[j].Transports)
		}
		for j := range n.Groups {
			n.Groups[j].Transports = required(n.Groups[j].Transports)
			overrides(n.Groups[j].Overrides)
		}
		for j := range n.GroupLinks {
			n.GroupLinks[j].Transports = required(n.GroupLinks[j].Transports)
			overrides(n.GroupLinks[j].Overrides)
		}
	}
}

// assignIndexes gives every new Node its wire index.
func assignIndexes(state *model.State) error {
	for i := range state.Networks {
		if err := state.Networks[i].AssignIndexes(); err != nil {
			return err
		}
	}
	return nil
}

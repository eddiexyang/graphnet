package model

import "net/netip"

// Snapshot is the durable, least-privilege configuration sent to one Agent.
// An empty Networks list actively removes all previous memberships.
type Snapshot struct {
	Schema              int              `json:"schema"`
	Revision            uint64           `json:"revision"`
	AgentID             ID               `json:"agent_id"`
	ListenPort          uint16           `json:"listen_port"`
	Endpoints           []Endpoint       `json:"endpoints"`
	STUNServers         []string         `json:"stun_servers,omitempty"`
	ExcludeContainerIPs bool             `json:"exclude_container_ips,omitempty"`
	Networks            []NetworkConfig  `json:"networks"`
	Servers             *ServerDirectory `json:"servers,omitempty"`
}

type NetworkConfig struct {
	ID          ID            `json:"id"`
	Name        string        `json:"name"`
	CIDR        netip.Prefix  `json:"cidr"`
	MTU         int           `json:"mtu"`
	KeyExchange KeyExchange   `json:"key_exchange,omitempty"`
	Cipher      CipherSuite   `json:"cipher"`
	Self        Node          `json:"self"`
	Directory   []Destination `json:"directory"`
	Peers       []Peer        `json:"peers"`
	Routes      []Route       `json:"routes"`
	// EqualCostPaths is the Network's setting; Agents apply it per hop.
	EqualCostPaths EqualCostPaths `json:"equal_cost_paths,omitempty"`
	// FailoverTime is the Network's failover time in milliseconds; see
	// Network.FailoverTime.
	FailoverTime uint32 `json:"failover_time_ms,omitempty"`
	// TCPProxy is the Network's; see Network.TCPProxy.
	TCPProxy bool `json:"tcp_proxy,omitempty"`
	// Topology lists the network's usable edges so Agents can compute routes
	// from link-state advertisements without the controller.
	Topology []TopologyEdge `json:"topology,omitempty"`
}

// TopologyEdge is an enabled edge between two admitted nodes.
type TopologyEdge struct {
	ID     ID     `json:"id"`
	A      ID     `json:"a"`
	B      ID     `json:"b"`
	Weight uint32 `json:"weight"`
}

type Destination struct {
	AdvertisedSubnets []AdvertisedSubnet `json:"advertised_subnets,omitempty"`
	// Client destinations are never transit hops; see Node.Client.
	Client    bool       `json:"client,omitempty"`
	NodeID    ID         `json:"node_id"`
	Address   netip.Addr `json:"address"`
	PublicKey []byte     `json:"public_key,omitempty"`
	// Index names the Node on the wire; see Node.Index.
	Index uint16 `json:"index"`
}

type Peer struct {
	Node      Node       `json:"node"`
	PublicKey []byte     `json:"public_key"`
	Endpoints []Endpoint `json:"endpoints"`
	Edge      Edge       `json:"edge"`
	// LinkFeatures are the peer's Agent's (wire.LinkFeatures): additions to
	// the Link protocol go only to a peer that has them.
	LinkFeatures uint64 `json:"link_features,omitempty"`
}

type Route struct {
	Destination ID     `json:"destination"`
	NextHop     ID     `json:"next_hop"`
	Cost        uint64 `json:"cost"`
	// Alternates are the other next hops of equal cost, in Node ID order.
	// NextHop is always the lowest.
	Alternates []ID `json:"alternates,omitempty"`
}

// Clone gives each runtime configuration its own backing slices.
func (s Snapshot) Clone() Snapshot {
	out := s
	out.Servers = s.Servers.Clone()
	out.Endpoints = append([]Endpoint{}, s.Endpoints...)
	out.STUNServers = append([]string(nil), s.STUNServers...)
	out.Networks = append([]NetworkConfig{}, s.Networks...)
	for i := range out.Networks {
		n := &out.Networks[i]
		n.Self = n.Self.Clone()
		n.Directory = append([]Destination{}, n.Directory...)
		for j := range n.Directory {
			n.Directory[j].AdvertisedSubnets = append([]AdvertisedSubnet(nil), n.Directory[j].AdvertisedSubnets...)
			n.Directory[j].PublicKey = append([]byte(nil), n.Directory[j].PublicKey...)
		}
		n.Routes = append([]Route{}, n.Routes...)
		for j := range n.Routes {
			n.Routes[j].Alternates = append([]ID(nil), n.Routes[j].Alternates...)
		}
		n.Topology = append([]TopologyEdge(nil), n.Topology...)
		n.Peers = append([]Peer{}, n.Peers...)
		for j := range n.Peers {
			p := &n.Peers[j]
			p.Node = p.Node.Clone()
			p.PublicKey = append([]byte{}, p.PublicKey...)
			p.Endpoints = append([]Endpoint{}, p.Endpoints...)
			p.Edge.Transports = append([]Transport{}, p.Edge.Transports...)
		}
	}
	return out
}

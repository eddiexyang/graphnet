package model

import (
	"net/netip"
	"time"

	"github.com/eddiexyang/graphnet/internal/wire"
)

const (
	// SchemaVersion 3 names a Network's failover time failover_time_ms and
	// has no XChaCha20-Poly1305 networks.
	SchemaVersion = 3
	DefaultPort   = 24752
	// DefaultMTU fits a 1500-byte IPv6 path after the IPv6 and UDP headers
	// and a compact UDP frame: its 5-byte header, a 16-byte tag and the IP
	// prefix folded into one byte. A Link to a peer without compact frames
	// has 5 bytes more of framing.
	DefaultMTU = 1500 - 40 - 8 - 22
	// MinMTU is IPv6's minimum.
	MinMTU       = 1280
	MaxMTU       = wire.MaxIPPacket
	MaxNodes     = 10000
	MaxEdges     = 100000
	MaxEndpoints = 64
)

type Transport string

const (
	UDP Transport = "udp"
	TCP Transport = "tcp"
	WS  Transport = "ws"
	WSS Transport = "wss"
)

func (t Transport) Valid() bool {
	switch t {
	case UDP, TCP, WS, WSS:
		return true
	}
	return false
}

type EndpointSource string

const (
	Interface EndpointSource = "interface"
	Observed  EndpointSource = "observed"
	Manual    EndpointSource = "manual"
)

type Endpoint struct {
	ID        ID        `json:"id"`
	Transport Transport `json:"transport"`
	// URL includes scheme, host and explicit port.
	URL    string         `json:"url"`
	Source EndpointSource `json:"source"`
	// Observed mappings are ephemeral, including their externally mapped port.
	ExpiresAt time.Time `json:"expires_at,omitempty"`
}

type Agent struct {
	Update              *UpdateRequest `json:"update,omitempty"`
	ID                  ID             `json:"id"`
	Name                string         `json:"name"`
	PublicKey           []byte         `json:"public_key"`
	Endpoints           []Endpoint     `json:"endpoints"`
	ListenPort          uint16         `json:"listen_port"`
	Revoked             bool           `json:"revoked"`
	STUNServers         []string       `json:"stun_servers,omitempty"`
	ExcludeContainerIPs bool           `json:"exclude_container_ips,omitempty"`
	// LinkFeatures are those the Agent last stated (wire.LinkFeatures).
	LinkFeatures uint64 `json:"link_features,omitempty"`
}

type Position struct {
	X float64 `json:"x"`
	Y float64 `json:"y"`
}

// GatewayMode is what an Agent does for traffic to a subnet its Node
// advertises: off leaves forwarding to the host's own configuration, snat
// forwards it with source NAT.
type GatewayMode string

const (
	GatewayOff  GatewayMode = "off"
	GatewaySNAT GatewayMode = "snat"
)

// gatewayRoute is the mode GraphNet had that forwarded without source NAT,
// which needs the routes back to the overlay that operators configure: it is
// off now.
const gatewayRoute GatewayMode = "route"

// RetireRouteGateways makes subnets in the former route mode off, in a copy
// of subnets when there are any, and returns the subnets and how many.
func RetireRouteGateways(subnets []AdvertisedSubnet) ([]AdvertisedSubnet, int) {
	n := 0
	for i := range subnets {
		if subnets[i].GatewayMode == gatewayRoute {
			if n == 0 {
				subnets = append([]AdvertisedSubnet(nil), subnets...)
			}
			subnets[i].GatewayMode = GatewayOff
			n++
		}
	}
	return subnets, n
}

func (s *Snapshot) hasRouteGateways() bool {
	route := func(subnets []AdvertisedSubnet) bool {
		_, n := RetireRouteGateways(subnets)
		return n > 0
	}
	for _, network := range s.Networks {
		if route(network.Self.AdvertisedSubnets) {
			return true
		}
		for _, d := range network.Directory {
			if route(d.AdvertisedSubnets) {
				return true
			}
		}
		for _, p := range network.Peers {
			if route(p.Node.AdvertisedSubnets) {
				return true
			}
		}
	}
	return false
}

// RetireRouteGateways makes the state's subnets in the former route mode off
// and returns how many.
func (s *State) RetireRouteGateways() int {
	total := 0
	for i := range s.Networks {
		for j := range s.Networks[i].Nodes {
			node := &s.Networks[i].Nodes[j]
			var n int
			node.AdvertisedSubnets, n = RetireRouteGateways(node.AdvertisedSubnets)
			total += n
		}
	}
	return total
}

// RetireRouteGateways makes the snapshot's subnets in the former route mode
// off, as an older controller sends them, and returns how many. It copies
// what it changes: the snapshot it was given may share its networks.
func (s *Snapshot) RetireRouteGateways() int {
	if !s.hasRouteGateways() {
		return 0
	}
	s.Networks = append([]NetworkConfig(nil), s.Networks...)
	total := 0
	for i := range s.Networks {
		s.Networks[i].Directory = append([]Destination(nil), s.Networks[i].Directory...)
		s.Networks[i].Peers = append([]Peer(nil), s.Networks[i].Peers...)
	}
	for i := range s.Networks {
		network := &s.Networks[i]
		var n int
		network.Self.AdvertisedSubnets, n = RetireRouteGateways(network.Self.AdvertisedSubnets)
		total += n
		for j := range network.Directory {
			network.Directory[j].AdvertisedSubnets, n = RetireRouteGateways(network.Directory[j].AdvertisedSubnets)
			total += n
		}
		for j := range network.Peers {
			network.Peers[j].Node.AdvertisedSubnets, n = RetireRouteGateways(network.Peers[j].Node.AdvertisedSubnets)
			total += n
		}
	}
	return total
}

type AdvertisedSubnet struct {
	Prefix      netip.Prefix `json:"prefix"`
	GatewayMode GatewayMode  `json:"gateway_mode"`
	// Metric is added to the path cost when several Nodes advertise the
	// prefix; each Node uses the advertiser with the lowest sum.
	Metric uint32 `json:"metric,omitempty"`
}

type Node struct {
	// Client marks an Agent node that only originates and receives its own
	// traffic, such as an embedded client node. Routes never pass through it,
	// and it advertises no subnets.
	Client            bool               `json:"client,omitempty"`
	AdvertisedSubnets []AdvertisedSubnet `json:"advertised_subnets,omitempty"`
	ID                ID                 `json:"id"`
	AgentID           ID                 `json:"agent_id"`
	Name              string             `json:"name"`
	Address           netip.Addr         `json:"address"`
	Position          Position           `json:"position"`
	// Index names the Node on the wire within its network; see
	// Network.AssignIndexes.
	Index uint16 `json:"index"`
}

type ConnectionMethods struct {
	IPv4Direct         bool `json:"ipv4_direct"`
	IPv6Direct         bool `json:"ipv6_direct"`
	HolePunch          bool `json:"hole_punch"`
	HolePunchExtension bool `json:"hole_punch_extension,omitempty"`
}

type Edge struct {
	ID         ID                `json:"id"`
	A          ID                `json:"a"`
	B          ID                `json:"b"`
	Weight     uint32            `json:"weight"`
	Enabled    bool              `json:"enabled"`
	Transports []Transport       `json:"transports"`
	Methods    ConnectionMethods `json:"methods"`
	// PreferredCandidate survives reconnects; an unavailable preference falls back to auto.
	PreferredCandidate string `json:"preferred_candidate,omitempty"`
}

type KeyExchange string

const (
	KEXX25519          KeyExchange = "x25519"
	KEXX25519MLKEM768  KeyExchange = "x25519-mlkem768"
	KEXX25519MLKEM1024 KeyExchange = "x25519-mlkem1024"
	KEXMLKEM768        KeyExchange = "mlkem768"
	KEXMLKEM1024       KeyExchange = "mlkem1024"
)

func (k KeyExchange) Effective() KeyExchange {
	if k == "" {
		return KEXX25519
	}
	return k
}

func (k KeyExchange) Valid() bool {
	switch k {
	case "", KEXX25519, KEXX25519MLKEM768, KEXX25519MLKEM1024, KEXMLKEM768, KEXMLKEM1024:
		return true
	default:
		return false
	}
}

type CipherSuite string

const (
	AES128GCM        CipherSuite = "aes-128-gcm"
	AES256GCM        CipherSuite = "aes-256-gcm"
	ChaCha20Poly1305 CipherSuite = "chacha20-poly1305"
)

// FailoverTime bounds, in milliseconds. A Network's FailoverTime is
// the time within which traffic leaves a failed Link: detection and the move
// to the next route together.
const (
	MinFailoverTime = 1000
	MaxFailoverTime = 120_000
)

// DefaultFailoverTime is the failover time of Networks without one.
const DefaultFailoverTime = 6 * time.Second

// FailoverDuration converts a FailoverTime setting.
func FailoverDuration(ms uint32) time.Duration {
	if ms == 0 {
		return DefaultFailoverTime
	}
	return time.Duration(ms) * time.Millisecond
}

// PathLossLifetime is how long a stream, or a TCP session's end, waits for a
// path again before it is given up: five Link timeouts, half the failover
// time each.
func PathLossLifetime(failover time.Duration) time.Duration {
	return 5 * (failover / 2)
}

func validFailoverTime(ms uint32) bool {
	return ms == 0 || ms >= MinFailoverTime && ms <= MaxFailoverTime
}

// EqualCostPaths chooses among equal-cost next hops and exits: the lowest
// Node ID (the default, also for ""), or a hash of the flow.
type EqualCostPaths string

const (
	EqualCostLowestID EqualCostPaths = "lowest-id"
	EqualCostECMP     EqualCostPaths = "ecmp"
)

func (e EqualCostPaths) Valid() bool {
	return e == "" || e == EqualCostLowestID || e == EqualCostECMP
}

func (c CipherSuite) Valid() bool {
	switch c {
	case AES128GCM, AES256GCM, ChaCha20Poly1305:
		return true
	default:
		return false
	}
}

type Network struct {
	GroupLinks  []GroupLink     `json:"group_links,omitempty"`
	Groups      []FullMeshGroup `json:"groups,omitempty"`
	ID          ID              `json:"id"`
	Name        string          `json:"name"`
	CIDR        netip.Prefix    `json:"cidr"`
	MTU         int             `json:"mtu"`
	KeyExchange KeyExchange     `json:"key_exchange,omitempty"`
	Cipher      CipherSuite     `json:"cipher"`
	Nodes       []Node          `json:"nodes"`
	Edges       []Edge          `json:"edges"`
	// LastIndex is the Node index assigned last; indexes are not reused
	// until they wrap.
	LastIndex uint16 `json:"last_index,omitempty"`
	// EqualCostPaths applies to next hops and to advertisers of one prefix.
	EqualCostPaths EqualCostPaths `json:"equal_cost_paths,omitempty"`
	// FailoverTime bounds, in milliseconds (0 for the default), the time in
	// which traffic leaves a failed Link: a Link times out after half of it,
	// heartbeats every third of that, and the rest is left to reroute.
	FailoverTime uint32 `json:"failover_time_ms,omitempty"`
	// TCPProxy terminates TCP where it enters the Network and carries it to
	// its exit as a stream on every hop. It requires every Edge to allow
	// only reliable carriers; when off, TCP crosses as IP packets.
	TCPProxy bool `json:"tcp_proxy,omitempty"`
}

// ReliableTransport reports a carrier that delivers in order without loss,
// which TCPProxy requires of every Edge.
func ReliableTransport(t Transport) bool { return t != UDP }

// DefaultTransports are a new Edge's: UDP and TCP, or TCP alone where
// TCPProxy allows no UDP.
func (n Network) DefaultTransports() []Transport {
	if n.TCPProxy {
		return []Transport{TCP}
	}
	return []Transport{UDP, TCP}
}

type State struct {
	Schema    int       `json:"schema"`
	Revision  uint64    `json:"revision"`
	Agents    []Agent   `json:"agents"`
	Networks  []Network `json:"networks"`
	ClusterID ID        `json:"cluster_id,omitempty"`
	ClusterCA []byte    `json:"cluster_ca,omitempty"`
	Servers   []Server  `json:"servers,omitempty"`
}

func EmptyState() State {
	return State{Schema: SchemaVersion, Agents: []Agent{}, Networks: []Network{}}
}

// Clone prevents callers from retaining references into shared mutable state.
func (s State) Clone() State {
	out := s
	out.ClusterCA = append([]byte(nil), s.ClusterCA...)
	out.Servers = CloneServers(s.Servers)
	out.Agents = append([]Agent{}, s.Agents...)
	for i := range out.Agents {
		if s.Agents[i].Update != nil {
			u := *s.Agents[i].Update
			out.Agents[i].Update = &u
		}
		out.Agents[i].PublicKey = append([]byte(nil), s.Agents[i].PublicKey...)
		out.Agents[i].Endpoints = append([]Endpoint{}, s.Agents[i].Endpoints...)
		out.Agents[i].STUNServers = append([]string(nil), s.Agents[i].STUNServers...)
	}
	out.Networks = append([]Network{}, s.Networks...)
	for i := range out.Networks {
		n := &out.Networks[i]
		n.GroupLinks = append([]GroupLink(nil), n.GroupLinks...)
		for j := range n.GroupLinks {
			n.GroupLinks[j].Transports = append([]Transport(nil), n.GroupLinks[j].Transports...)
			n.GroupLinks[j].Overrides = cloneOverrides(n.GroupLinks[j].Overrides)
		}
		n.Groups = append([]FullMeshGroup(nil), n.Groups...)
		for j := range n.Groups {
			if n.Groups[j].Weight != nil {
				weight := *n.Groups[j].Weight
				n.Groups[j].Weight = &weight
			}
			n.Groups[j].Members = append([]ID(nil), n.Groups[j].Members...)
			n.Groups[j].Transports = append([]Transport(nil), n.Groups[j].Transports...)
			n.Groups[j].Overrides = cloneOverrides(n.Groups[j].Overrides)
		}
		n.Nodes = append([]Node{}, n.Nodes...)
		for j := range n.Nodes {
			n.Nodes[j] = n.Nodes[j].Clone()
		}
		n.Edges = append([]Edge{}, n.Edges...)
		for j := range n.Edges {
			n.Edges[j].Transports = append([]Transport{}, n.Edges[j].Transports...)
		}
	}
	return out
}

func (n Node) Clone() Node {
	n.AdvertisedSubnets = append([]AdvertisedSubnet(nil), n.AdvertisedSubnets...)
	return n
}

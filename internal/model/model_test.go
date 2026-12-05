package model_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

func TestValidateTopology(t *testing.T) {
	if err := testutil.Topology().Validate(); err != nil {
		t.Fatal(err)
	}
	tests := map[string]func(*model.State){
		"extension without hole punch": func(s *model.State) {
			s.Networks[0].Edges[0].Methods.HolePunch = false
			s.Networks[0].Edges[0].Methods.HolePunchExtension = true
		},
		"invalid gateway mode": func(s *model.State) {
			s.Networks[0].Nodes[0].AdvertisedSubnets = []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("192.168.0.0/24"), GatewayMode: "invalid"}}
		},
		"duplicate advertised subnet on a node": func(s *model.State) {
			entry := model.AdvertisedSubnet{Prefix: netip.MustParsePrefix("192.168.0.0/24"), GatewayMode: model.GatewayOff}
			s.Networks[0].Nodes[0].AdvertisedSubnets = []model.AdvertisedSubnet{entry, entry}
		},
		"unknown equal-cost paths": func(s *model.State) { s.Networks[0].EqualCostPaths = "random" },
		"advertised overlay subnet": func(s *model.State) {
			s.Networks[0].Nodes[0].AdvertisedSubnets = []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("10.42.0.0/25"), GatewayMode: model.GatewayOff}}
		},
		"duplicate ID":        func(s *model.State) { s.Networks[0].ID = s.Agents[0].ID },
		"zero ID":             func(s *model.State) { s.Networks[0].ID = "00000000000000000000000000000000" },
		"duplicate identity":  func(s *model.State) { s.Agents[1].PublicKey = s.Agents[0].PublicKey },
		"bad key":             func(s *model.State) { s.Agents[0].PublicKey = nil },
		"missing agent":       func(s *model.State) { s.Networks[0].Nodes[0].AgentID = testutil.ID(999) },
		"repeated membership": func(s *model.State) { s.Networks[0].Nodes[1].AgentID = s.Networks[0].Nodes[0].AgentID },
		"duplicate IP":        func(s *model.State) { s.Networks[0].Nodes[1].Address = s.Networks[0].Nodes[0].Address },
		"out of subnet":       func(s *model.State) { s.Networks[0].Nodes[0].Address = netip.MustParseAddr("10.43.0.1") },
		"broadcast":           func(s *model.State) { s.Networks[0].Nodes[0].Address = netip.MustParseAddr("10.42.0.255") },
		"network address":     func(s *model.State) { s.Networks[0].Nodes[0].Address = netip.MustParseAddr("10.42.0.0") },
		"noncanonical prefix": func(s *model.State) { s.Networks[0].CIDR = netip.MustParsePrefix("10.42.0.1/24") },
		"duplicate edge": func(s *model.State) {
			e := s.Networks[0].Edges[0]
			e.ID = testutil.ID(99)
			e.A, e.B = e.B, e.A
			s.Networks[0].Edges = append(s.Networks[0].Edges, e)
		},
		"self edge":            func(s *model.State) { s.Networks[0].Edges[0].B = s.Networks[0].Edges[0].A },
		"dangling edge":        func(s *model.State) { s.Networks[0].Edges[0].B = testutil.ID(999) },
		"zero weight":          func(s *model.State) { s.Networks[0].Edges[0].Weight = 0 },
		"unknown cipher":       func(s *model.State) { s.Networks[0].Cipher = "none" },
		"unknown key exchange": func(s *model.State) { s.Networks[0].KeyExchange = "none" },
		"mlkem512 rejected":    func(s *model.State) { s.Networks[0].KeyExchange = "mlkem512" },
		"invalid MTU":          func(s *model.State) { s.Networks[0].MTU = 65535 },
		"removed transport": func(s *model.State) {
			s.Agents[0].Endpoints[0].Transport = "wss"
		},
		"missing expiry": func(s *model.State) { s.Agents[0].Endpoints[0].Source = model.Observed },
		"overlapping networks": func(s *model.State) {
			n := s.Networks[0]
			n.ID = testutil.ID(99)
			n.Edges = nil
			n.Nodes = []model.Node{n.Nodes[0]}
			n.Nodes[0].ID = testutil.ID(98)
			s.Networks = append(s.Networks, n)
		},
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			s := testutil.Topology()
			change(&s)
			if err := s.Validate(); err == nil {
				t.Fatal("accepted invalid state")
			}
		})
	}
}

// Several Nodes may advertise one prefix, each with its own metric.
func TestSharedAdvertisedSubnet(t *testing.T) {
	s := testutil.Topology()
	if model.SharedPrefixes(s.Networks[0].Nodes) {
		t.Fatal("topology without subnets reported shared prefixes")
	}
	for i := 0; i < 2; i++ {
		s.Networks[0].Nodes[i].AdvertisedSubnets = []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("192.168.0.0/24"), GatewayMode: model.GatewayOff, Metric: uint32(10 * (i + 1))}}
	}
	s.Networks[0].EqualCostPaths = model.EqualCostECMP
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !model.SharedPrefixes(s.Networks[0].Nodes) {
		t.Fatal("shared prefix not reported")
	}
}

func TestKeyExchangeValidationAndDelta(t *testing.T) {
	if model.KeyExchange("").Effective() != model.KEXX25519 {
		t.Fatalf("empty KeyExchange effective = %q, want %q", model.KeyExchange("").Effective(), model.KEXX25519)
	}
	valid := []model.KeyExchange{
		"",
		model.KEXX25519,
		model.KEXX25519MLKEM768,
		model.KEXX25519MLKEM1024,
		model.KEXMLKEM768,
		model.KEXMLKEM1024,
	}
	for _, kex := range valid {
		s := testutil.Topology()
		s.Networks[0].KeyExchange = kex
		if err := s.Validate(); err != nil {
			t.Fatalf("KeyExchange %q rejected: %v", kex, err)
		}
		if kex != "" && kex.Effective() != kex {
			t.Fatalf("Effective(%q) = %q", kex, kex.Effective())
		}
	}

	agentID := testutil.ID(10)
	nodeA, nodeB := testutil.ID(20), testutil.ID(21)
	base := model.Snapshot{
		Schema:     model.SchemaVersion,
		Revision:   1,
		AgentID:    agentID,
		ListenPort: 51820,
		Networks: []model.NetworkConfig{{
			ID:          testutil.ID(1),
			Name:        "net",
			CIDR:        netip.MustParsePrefix("10.42.0.0/24"),
			MTU:         model.DefaultMTU,
			KeyExchange: model.KEXX25519,
			Cipher:      model.AES128GCM,
			Self:        model.Node{ID: nodeA, AgentID: agentID, Name: "a", Address: netip.MustParseAddr("10.42.0.1"), Index: 1},
			Directory: []model.Destination{
				{NodeID: nodeA, Address: netip.MustParseAddr("10.42.0.1"), Index: 1},
				{NodeID: nodeB, Address: netip.MustParseAddr("10.42.0.2"), Index: 2},
			},
		}},
	}
	if err := base.Validate(agentID); err != nil {
		t.Fatalf("base snapshot validate: %v", err)
	}
	bad := base.Clone()
	bad.Networks[0].KeyExchange = "x25519-mlkem512"
	if err := bad.Validate(agentID); err == nil {
		t.Fatal("snapshot accepted unsupported key exchange")
	}
	next := base.Clone()
	next.Revision = 2
	next.Networks[0].KeyExchange = model.KEXX25519MLKEM768
	if err := next.Validate(agentID); err != nil {
		t.Fatalf("next snapshot validate: %v", err)
	}
	if delta := model.EndpointDeltaFrom(base, next); delta != nil {
		t.Fatalf("EndpointDeltaFrom should decline key exchange change, got %+v", delta)
	}
}

// The TCP proxy needs every Edge, group Edges included, to allow only
// reliable carriers; the refusal names every Edge that allows UDP.
func TestTCPProxyRequiresReliableEdges(t *testing.T) {
	s := testutil.Topology()
	n := &s.Networks[0]
	n.TCPProxy = true
	err := s.Validate()
	if err == nil {
		t.Fatal("the TCP proxy was accepted beside UDP Edges")
	}
	for _, e := range n.Edges {
		if !strings.Contains(err.Error(), string(e.ID)) {
			t.Fatalf("the refusal does not name Edge %s: %v", e.ID, err)
		}
	}
	for i := range n.Edges {
		n.Edges[i].Transports = []model.Transport{model.TCP, model.QUIC, model.WS, model.WSS}
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	// With the proxy on, UDP cannot be added to an Edge or a group.
	n.Edges[1].Transports = append(n.Edges[1].Transports, model.UDP)
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), string(n.Edges[1].ID)) || strings.Contains(err.Error(), string(n.Edges[0].ID)) {
		t.Fatalf("UDP on one Edge: %v", err)
	}
	n.Edges[1].Transports = []model.Transport{model.TCP}
	n.Edges = n.Edges[:1]
	n.Groups = []model.FullMeshGroup{{ID: testutil.ID(90), Name: "Mesh", Members: []model.ID{n.Nodes[2].ID, n.Nodes[3].ID}, Transports: []model.Transport{model.UDP}, Methods: model.ConnectionMethods{IPv4Direct: true}}}
	if err := s.Validate(); err == nil {
		t.Fatal("the TCP proxy was accepted beside a UDP group")
	}
	n.TCPProxy = false
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
}

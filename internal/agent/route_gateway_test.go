package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
)

// A data plane applies a configuration with a subnet in gateway mode route,
// as a controller that had it sends one, with the subnet off: it warns, and
// its network keeps a device and forwarding rather than losing the whole
// configuration.
func TestDataPlaneAppliesRouteGatewayAsOff(t *testing.T) {
	state := testutil.Topology()
	state.Agents = state.Agents[:1]
	state.Networks[0].Nodes = state.Networks[0].Nodes[:1]
	state.Networks[0].Edges = nil
	state.Agents[0].ListenPort = testutil.AgentPort(t)
	state.Networks[0].Nodes[0].AdvertisedSubnets = []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), GatewayMode: model.GatewayOff}}
	compiled, err := routing.Compile(state, state.Agents[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(compiled)
	raw = bytes.ReplaceAll(raw, []byte(`"gateway_mode":"off"`), []byte(`"gateway_mode":"route"`))
	var snapshot model.Snapshot
	if err := json.Unmarshal(raw, &snapshot); err != nil {
		t.Fatal(err)
	}
	var logs bytes.Buffer
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 1
	agent, err := NewDataPlane(t.Context(), ed25519.NewKeyFromSeed(seed), DataPlaneOptions{
		BindHost: "127.0.0.1", Embedded: true, Logger: slog.New(slog.NewTextHandler(&logs, nil)),
		TunnelFactory: func(cfg tunnel.Config) (tunnel.Device, error) { return newKernelTUN(cfg, true) },
	})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	if err := agent.Apply(context.Background(), snapshot); err != nil {
		t.Fatalf("a configuration in route mode: %v", err)
	}
	applied := agent.state.Load()
	if subnets := applied.snapshot.Networks[0].Self.AdvertisedSubnets; len(subnets) != 1 || subnets[0].GatewayMode != model.GatewayOff {
		t.Fatalf("applied subnets %+v, want off", subnets)
	}
	if applied.devices[state.Networks[0].ID] == nil || agent.Health() != nil {
		t.Fatalf("the network has no working device: %v", agent.Health())
	}
	if !strings.Contains(logs.String(), "gateway mode route") {
		t.Fatalf("the data plane said: %s", logs.String())
	}
	if strings.Contains(string(raw), `"off"`) || !strings.Contains(string(raw), `"route"`) {
		t.Fatal("the test sent no subnet in route mode")
	}
}

//go:build linux

package agent

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
	"github.com/vishvananda/netlink"
)

// refusingTUN is a kernel TUN that refuses every change in place.
type refusingTUN struct{ tunnel.Device }

func (refusingTUN) HoldsName()                      {}
func (refusingTUN) Reconfigure(tunnel.Config) error { return errors.New("refused") }

// A change in place the device refuses rebuilds it; when the rebuilt device
// does not open either, the configuration is not applied, and TUN recovery
// opens the device again under the same name, as the configuration in force
// has it.
func TestTUNRecoveryAfterAFailedRebuild(t *testing.T) {
	if !inNetNamespace(t) {
		return
	}
	// The Agent listens on loopback, which a new namespace has down.
	lo, err := netlink.LinkByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(lo); err != nil {
		t.Fatal(err)
	}
	state := testutil.Topology()
	state.Agents = state.Agents[:1]
	state.Networks[0].Nodes = state.Networks[0].Nodes[:1]
	state.Networks[0].Edges = nil
	state.Agents[0].ListenPort = testutil.AgentPort(t)
	network := state.Networks[0]
	name := tunnel.NetworkName(string(network.ID))

	var mu sync.Mutex
	var opened []tunnel.Config
	failNext := false
	factory := func(cfg tunnel.Config) (tunnel.Device, error) {
		mu.Lock()
		defer mu.Unlock()
		opened = append(opened, cfg)
		if failNext {
			failNext = false
			return nil, errors.New("open refused")
		}
		device, err := tunnel.Open(cfg)
		if err != nil {
			return nil, err
		}
		return refusingTUN{device}, nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	seed := make([]byte, ed25519.SeedSize)
	seed[0] = 1
	agent, err := NewDataPlane(ctx, ed25519.NewKeyFromSeed(seed), DataPlaneOptions{BindHost: "127.0.0.1", TunnelFactory: factory})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	apply := func(mtu int) error {
		state.Revision++
		state.Networks[0].MTU = mtu
		snapshot, err := routing.Compile(state, state.Agents[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		return agent.Apply(ctx, snapshot)
	}
	if err := apply(1400); err != nil {
		t.Fatal(err)
	}
	first, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("no %s: %v", name, err)
	}

	mu.Lock()
	failNext = true
	mu.Unlock()
	err = apply(1300)
	if err == nil || !strings.Contains(err.Error(), "rebuild TUN: open refused") {
		t.Fatalf("a change whose rebuild failed: %v", err)
	}
	t.Logf("change: %v", err)

	deadline := time.Now().Add(15 * time.Second)
	for {
		link, err := netlink.LinkByName(name)
		if err == nil && link.Attrs().Index != first.Attrs().Index && agent.Health() == nil {
			if link.Attrs().MTU != 1400 {
				t.Fatalf("recovered %s with MTU %d, want the configuration in force, 1400", name, link.Attrs().MTU)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s not recovered: %v, health %v", name, err, agent.Health())
		}
		time.Sleep(100 * time.Millisecond)
	}
	if got := agent.state.Load().devices[network.ID].Name(); got != name {
		t.Fatalf("recovered device %q, want %q", got, name)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(opened) != 3 {
		t.Fatalf("opened %d devices, want the first, the failed rebuild and the recovery: %+v", len(opened), opened)
	}
	for i, cfg := range opened {
		if cfg.Name != name {
			t.Fatalf("device %d opened as %q, want %q", i, cfg.Name, name)
		}
	}
	if fmt.Sprint(opened[1].MTU, opened[2].MTU) != "1300 1400" {
		t.Fatalf("rebuild MTU %d and recovery MTU %d, want 1300 and 1400", opened[1].MTU, opened[2].MTU)
	}
}

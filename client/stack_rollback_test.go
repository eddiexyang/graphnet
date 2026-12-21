package client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/agent"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/routing"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
)

// A configuration the caller cancels after the data plane created a new
// stack, for an address change, is rolled back: the client keeps routing
// through the stack the data plane still uses.
func TestCancelledReconfigurationKeepsTheStack(t *testing.T) {
	state := testutil.Topology()
	state.Networks[0].Nodes[3].Client = true
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	state.Agents[3].PublicKey = key.Public().(ed25519.PublicKey)
	original := state.Networks[0].Nodes[3].Address
	moved := original
	for used := true; used; {
		moved, used = moved.Next(), false
		for _, node := range state.Networks[0].Nodes {
			used = used || node.Address == moved
		}
	}
	snapshot := func(mtu int, self netip.Addr) model.Snapshot {
		s := state
		s.Networks = []model.Network{state.Networks[0]}
		s.Networks[0].Nodes = append([]model.Node(nil), state.Networks[0].Nodes...)
		s.Networks[0].Nodes[3].Address = self
		s.Networks[0].MTU = mtu
		s.Revision++
		state.Revision = s.Revision
		compiled, err := routing.Compile(s, state.Agents[3].ID)
		if err != nil {
			t.Fatal(err)
		}
		return compiled
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	c := &Client{rawIP: newRawIPRelay(), nat: newPacketNAT(), done: make(chan struct{})}
	c.ctx = ctx
	var cancelApply context.CancelFunc
	runtime, err := agent.NewDataPlane(ctx, key, agent.DataPlaneOptions{Embedded: true, TunnelFactory: func(cfg tunnel.Config) (tunnel.Device, error) {
		device, err := c.newStack(cfg)
		if cancelApply != nil {
			cancelApply() // the caller gives up while the data plane prepares
		}
		return device, err
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	c.runtime = runtime

	if err := runtime.Apply(ctx, snapshot(1400, original)); err != nil {
		t.Fatal(err)
	}
	destination := state.Networks[0].Nodes[0].Address
	routeCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	_, before, err := c.route(routeCtx, destination)
	stop()
	if err != nil {
		t.Fatal(err)
	}

	applyCtx, cancelled := context.WithCancel(ctx)
	cancelApply = cancelled
	if err := runtime.Apply(applyCtx, snapshot(1400, moved)); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled reconfiguration: %v", err)
	}
	cancelApply = nil

	routeCtx, stop = context.WithTimeout(ctx, time.Second)
	defer stop()
	_, after, err := c.route(routeCtx, destination)
	if err != nil {
		t.Fatal("no stack after the rolled back reconfiguration:", err)
	}
	if after != before || after.address() != original {
		t.Fatalf("route uses another stack: address %s", after.address())
	}

	// An MTU change keeps the stack, its connections and its address, and
	// takes effect on the link at once.
	if err := runtime.Apply(ctx, snapshot(1300, original)); err != nil {
		t.Fatal(err)
	}
	routeCtx, stop = context.WithTimeout(ctx, time.Second)
	defer stop()
	_, resized, err := c.route(routeCtx, destination)
	if err != nil {
		t.Fatal(err)
	}
	if resized != before || resized.Configuration().MTU != 1300 || resized.link.MTU() != 1300 {
		t.Fatalf("MTU change replaced the stack or missed the link: same=%v MTU %d link %d", resized == before, resized.Configuration().MTU, resized.link.MTU())
	}
	if c.MTU() != 1300 {
		t.Fatalf("client MTU %d, want 1300", c.MTU())
	}
}

// A caller that gives up waiting for a route gets its own cancellation back,
// whatever kept the route from appearing.
func TestRouteReportsTheCallersCancellation(t *testing.T) {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	c := &Client{rawIP: newRawIPRelay(), nat: newPacketNAT(), done: make(chan struct{})}
	c.ctx = t.Context()
	runtime, err := agent.NewDataPlane(t.Context(), key, agent.DataPlaneOptions{Embedded: true, TunnelFactory: c.newStack})
	if err != nil {
		t.Fatal(err)
	}
	defer runtime.Close()
	c.runtime = runtime // never configured

	for _, tc := range []struct {
		name string
		want error
		ctx  func() (context.Context, context.CancelFunc)
	}{
		{"cancelled", context.Canceled, func() (context.Context, context.CancelFunc) {
			ctx, cancel := context.WithCancel(t.Context())
			time.AfterFunc(50*time.Millisecond, cancel)
			return ctx, cancel
		}},
		{"deadline", context.DeadlineExceeded, func() (context.Context, context.CancelFunc) {
			return context.WithTimeout(t.Context(), 50*time.Millisecond)
		}},
	} {
		ctx, cancel := tc.ctx()
		_, _, err := c.route(ctx, testutil.Topology().Networks[0].Nodes[0].Address)
		cancel()
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v does not report %v", tc.name, err, tc.want)
		}
		if !errors.Is(err, agent.ErrNotConfigured) {
			t.Fatalf("%s: %v lost why no route appeared", tc.name, err)
		}
	}
}

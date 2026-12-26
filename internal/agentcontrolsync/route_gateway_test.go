package agentcontrolsync

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/eddiexyang/graphnet/internal/model"
	bolt "go.etcd.io/bbolt"
)

// withRouteGateway is snapshot as a controller that had route mode sends it:
// the Agent's own Node advertises a subnet in that mode, in its Directory
// entry too.
func withRouteGateway(t *testing.T, snapshot model.Snapshot) model.Snapshot {
	t.Helper()
	network := &snapshot.Networks[0]
	subnets := []model.AdvertisedSubnet{{Prefix: netip.MustParsePrefix("192.168.10.0/24"), GatewayMode: model.GatewayOff}}
	network.Self.AdvertisedSubnets = subnets
	for i := range network.Directory {
		if network.Directory[i].NodeID == network.Self.ID {
			network.Directory[i].AdvertisedSubnets = subnets
		}
	}
	raw, err := json.Marshal(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte(`"gateway_mode":"off"`), []byte(`"gateway_mode":"route"`))
	var out model.Snapshot
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	if out.Validate(out.AgentID) == nil {
		t.Fatal("a snapshot in route mode validated as it is")
	}
	return out
}

// An Agent takes a configuration with a subnet in gateway mode route, from a
// controller that had it, with the subnet off: it warns, and does not refuse
// the configuration, which would leave it without one.
func TestAgentTakesRouteGatewayAsOff(t *testing.T) {
	cache, _, _ := registeredController(t)
	base, _, _ := cache.Snapshots()
	reg, _ := cache.Registration()
	base.Servers = reg.Directory.Clone()
	base.Servers.Revision = base.Revision
	sent := withRouteGateway(t, *base)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{model.ControlSubprotocol}})
		if err != nil {
			return
		}
		defer conn.CloseNow()
		if wsjson.Write(ctx, conn, model.ControlMessage{Type: "config", Snapshot: &sent}) != nil {
			return
		}
		wsjson.Write(ctx, conn, model.ControlMessage{Type: "heartbeat"})
		<-ctx.Done()
	}))
	defer server.Close()
	conn, _, err := websocket.Dial(ctx, strings.Replace(server.URL, "http://", "ws://", 1), &websocket.DialOptions{Subprotocols: []string{model.ControlSubprotocol}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()
	var logs bytes.Buffer
	c := &Client{cache: cache, options: Options{Logger: slog.New(slog.NewTextHandler(&logs, nil))}}
	updates, acks := make(chan model.Snapshot, 1), make(chan struct{}, 1)
	done := make(chan error, 1)
	go func() { done <- c.readControl(ctx, conn, base.AgentID, updates, acks, new(atomic.Bool)) }()
	var got model.Snapshot
	select {
	case got = <-updates:
	case err := <-done:
		t.Fatalf("the Agent refused the configuration: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if subnets := got.Networks[0].Self.AdvertisedSubnets; len(subnets) != 1 || subnets[0].GatewayMode != model.GatewayOff {
		t.Fatalf("subnets %+v, want off", subnets)
	}
	if !strings.Contains(logs.String(), "gateway mode route") || !strings.Contains(logs.String(), "subnets=2") {
		t.Fatalf("the Agent said: %s", logs.String())
	}
	cancel()
	<-done
}

// A configuration a controller that had route mode left on disk is still
// one to fall back to, with the subnet off.
func TestCachedRouteGatewayReadsOff(t *testing.T) {
	cache, _, _ := registeredController(t)
	base, _, _ := cache.Snapshots()
	stored := withRouteGateway(t, *base)
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	cache.mu.Lock()
	got, err := cache.snapshotFromLocked(raw)
	cache.mu.Unlock()
	if err != nil || got == nil {
		t.Fatalf("cached snapshot in route mode: %v %v", got, err)
	}
	if subnets := got.Networks[0].Self.AdvertisedSubnets; len(subnets) != 1 || subnets[0].GatewayMode != model.GatewayOff {
		t.Fatalf("subnets %+v, want off", subnets)
	}
}

// An Agent database written while the controller had route mode still gives
// the Agent its configuration to restore, with the subnet off.
func TestDiskFallbackRouteGatewayRestoresOff(t *testing.T) {
	f := newDiskFixture(t)
	f.seed(t, f.rev(5))
	stored := withRouteGateway(t, f.rev(6))
	raw, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"gateway_mode":"route"`)) {
		t.Fatal("the stored snapshot is not in route mode")
	}
	f.edit(t, func(b *bolt.Bucket) error {
		if err := b.Put(keyDesired, raw); err != nil {
			return err
		}
		return b.Put(keyApplied, raw)
	})
	c := f.open(t)
	defer c.Close()
	if c.fallback == nil || c.fallback.desired == nil || c.fallback.applied == nil {
		t.Fatalf("cached snapshots in route mode dropped: %+v", c.fallback)
	}
	for _, s := range []*model.Snapshot{c.fallback.desired, c.fallback.applied} {
		if subnets := s.Networks[0].Self.AdvertisedSubnets; len(subnets) != 1 || subnets[0].GatewayMode != model.GatewayOff {
			t.Fatalf("subnets %+v, want off", subnets)
		}
	}
	rt := &recordingRuntime{}
	r := NewReconciler(c, onDataPlane(t, rt))
	if got, err := r.RestoreFallback(t.Context()); err != nil || got != 6 {
		t.Fatalf("restore = %d, %v", got, err)
	}
	if applied := rt.revisions(); len(applied) != 1 || applied[0] != 6 {
		t.Fatalf("applied %v, want [6]", applied)
	}
}

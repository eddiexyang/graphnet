package store

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
	bolt "go.etcd.io/bbolt"
)

// A schema 2 state keeps its failover time under the new name, leaves
// XChaCha20-Poly1305 for ChaCha20-Poly1305 and the old default MTU for the
// new one.
func TestMigrateSchema2(t *testing.T) {
	raw := []byte(`{"schema":2,"networks":[
		{"id":"00000000000000000000000000000001","cipher":"xchacha20-poly1305","mtu":1422,"failure_detection_ms":3000},
		{"id":"00000000000000000000000000000002","cipher":"aes-128-gcm","mtu":1300}]}`)
	var state model.State
	if err := json.Unmarshal(raw, &state); err != nil {
		t.Fatal(err)
	}
	if err := migrate(&state, raw); err != nil {
		t.Fatal(err)
	}
	a, b := state.Networks[0], state.Networks[1]
	if state.Schema != model.SchemaVersion || a.FailoverTime != 3000 || a.Cipher != model.ChaCha20Poly1305 || a.MTU != model.DefaultMTU {
		t.Fatalf("migrated %+v", a)
	}
	if b.FailoverTime != 0 || b.Cipher != model.AES128GCM || b.MTU != 1300 {
		t.Fatalf("migrated %+v", b)
	}
}

// A stored state with subnets in gateway mode route, which GraphNet no
// longer has, reads with them off, and opening it says so.
func TestStoredRouteGatewaysReadOff(t *testing.T) {
	path := filepath.Join(t.TempDir(), "controller.db")
	db, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	state := testutil.Topology()
	state.Networks[0].Nodes[2].AdvertisedSubnets = []model.AdvertisedSubnet{
		{Prefix: netip.MustParsePrefix("192.168.10.0/24"), GatewayMode: model.GatewaySNAT},
		{Prefix: netip.MustParsePrefix("192.168.20.0/24"), GatewayMode: model.GatewayOff},
	}
	cur, _ := db.Read()
	if _, err := db.Update(cur.Revision, func(s *model.State) error { *s = state; return nil }); err != nil {
		t.Fatal(err)
	}
	// As a controller that had route mode stored it.
	err = db.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucket)
		raw := strings.Replace(string(b.Get(stateKey)), `"gateway_mode":"off"`, `"gateway_mode":"route"`, 1)
		if !strings.Contains(raw, `"route"`) {
			t.Fatal("no subnet to store in route mode")
		}
		return b.Put(stateKey, []byte(raw))
	})
	if err != nil {
		t.Fatal(err)
	}
	db.Close()

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)
	db, err = Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if !strings.Contains(logs.String(), "gateway mode route") || !strings.Contains(logs.String(), "subnets=1") {
		t.Fatalf("opening said: %s", logs.String())
	}
	read, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	got := read.Networks[0].Nodes[2].AdvertisedSubnets
	if len(got) != 2 || got[0].GatewayMode != model.GatewaySNAT || got[1].GatewayMode != model.GatewayOff {
		t.Fatalf("read subnets %+v, want snat and off", got)
	}
	// The next change stores them off.
	if _, err := db.Update(read.Revision, func(*model.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	db.db.View(func(tx *bolt.Tx) error {
		if raw := tx.Bucket(bucket).Get(stateKey); strings.Contains(string(raw), `"route"`) {
			t.Fatalf("stored again in route mode: %s", raw)
		}
		return nil
	})
}

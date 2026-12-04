package store

import (
	"encoding/json"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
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

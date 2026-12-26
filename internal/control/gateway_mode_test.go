package control_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/store"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// The API takes a subnet's gateway mode off or snat only: route, which
// GraphNet no longer has, is refused, saying which it takes.
func TestAPIRefusesRouteGatewayMode(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	cur, _ := db.Read()
	if _, err := db.Update(cur.Revision, func(s *model.State) error { *s = testutil.Topology(); return nil }); err != nil {
		t.Fatal(err)
	}
	apiToken := "0123456789abcdef0123456789abcdef"
	srv, err := control.New(db, control.Options{Password: "admin-password-1234", APIToken: apiToken})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	put := func(mode string) *httptest.ResponseRecorder {
		t.Helper()
		cur, _ := db.Read()
		network := cur.Networks[0]
		raw, _ := json.Marshal(network)
		var body map[string]any
		json.Unmarshal(raw, &body)
		body["nodes"].([]any)[2].(map[string]any)["advertised_subnets"] = []map[string]any{{"prefix": "192.168.10.0/24", "gateway_mode": mode}}
		raw, _ = json.Marshal(body)
		req := httptest.NewRequest("PUT", "/api/v1/networks/"+string(network.ID), bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", `"`+strconv.FormatUint(cur.Revision, 10)+`"`)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}
	rec := put("route")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "must be off or snat") {
		t.Fatalf("route: status %d %s, want 400 saying off or snat", rec.Code, rec.Body.String())
	}
	for _, mode := range []string{"off", "snat"} {
		if rec := put(mode); rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d %s", mode, rec.Code, rec.Body.String())
		}
	}
	state, _ := db.Read()
	if got := state.Networks[0].Nodes[2].AdvertisedSubnets; len(got) != 1 || got[0].GatewayMode != model.GatewaySNAT || got[0].Prefix != netip.MustParsePrefix("192.168.10.0/24") {
		t.Fatalf("stored subnets %+v", got)
	}
}

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// An Edge added without --transports gets its network's defaults: UDP and
// TCP, or TCP alone under the TCP proxy, which rejects any UDP.
func TestEdgeAddDefaultTransports(t *testing.T) {
	for _, proxy := range []bool{false, true} {
		state := testutil.Topology()
		network := &state.Networks[0]
		network.TCPProxy = proxy
		if proxy {
			for i := range network.Edges {
				network.Edges[i].Transports = []model.Transport{model.TCP}
			}
		}
		var added []model.Transport
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Method + " " + r.URL.Path {
			case "POST /api/v1/login":
				json.NewEncoder(w).Encode(map[string]string{"csrf_token": "csrf"})
			case "POST /api/v1/logout":
				w.WriteHeader(http.StatusNoContent)
			case "GET /api/v1/state":
				json.NewEncoder(w).Encode(state)
			case "PUT /api/v1/networks/" + string(network.ID):
				var put model.Network
				if err := json.NewDecoder(r.Body).Decode(&put); err != nil {
					http.Error(w, err.Error(), http.StatusBadRequest)
					return
				}
				added = put.Edges[len(put.Edges)-1].Transports
				next := state.Clone()
				next.Revision++
				next.Networks[0] = put
				json.NewEncoder(w).Encode(next)
			default:
				http.NotFound(w, r)
			}
		}))
		t.Setenv("GRAPHNET_ADMIN_PASSWORD", "password")
		args := []string{"edge", "add", "--server", server.URL, "--http", "--network", string(network.ID), "--a", string(network.Nodes[0].ID), "--b", string(network.Nodes[4].ID)}
		err := runAdmin(context.Background(), args, &bytes.Buffer{})
		server.Close()
		if err != nil {
			t.Fatalf("tcp_proxy %v: %v", proxy, err)
		}
		want := []model.Transport{model.UDP, model.TCP}
		if proxy {
			want = []model.Transport{model.TCP}
		}
		if !slices.Equal(added, want) {
			t.Fatalf("tcp_proxy %v: the Edge allows %v, want %v", proxy, added, want)
		}
	}
}

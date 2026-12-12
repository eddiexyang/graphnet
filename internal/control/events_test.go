package control

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/store"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// The controller keeps each event once: an Agent sending its events again
// on a new connection adds nothing, a restarted Agent numbering from 1 again
// adds its new ones, and only the latest model.MaxRetainedEvents stay.
func TestRetainEvents(t *testing.T) {
	start := time.Unix(1_700_000_000, 0)
	events := func(from, to uint64, at time.Time) []model.AgentEvent {
		var out []model.AgentEvent
		for seq := from; seq <= to; seq++ {
			out = append(out, model.AgentEvent{Seq: seq, At: at.Add(time.Duration(seq) * time.Millisecond), Kind: model.EventLinkUp})
		}
		return out
	}
	kept := retainEvents(nil, events(1, 5, start))
	if kept = retainEvents(kept, events(1, 7, start)); len(kept) != 7 || kept[6].Seq != 7 {
		t.Fatalf("a resend: %d events", len(kept))
	}
	restarted := start.Add(time.Hour)
	if kept = retainEvents(kept, events(1, 3, restarted)); len(kept) != 10 || kept[9].Seq != 3 || !kept[9].At.After(kept[6].At) {
		t.Fatalf("a restart: %d events", len(kept))
	}
	kept = retainEvents(kept, events(4, 4+model.MaxRetainedEvents, restarted))
	if len(kept) != model.MaxRetainedEvents || kept[len(kept)-1].Seq != 4+model.MaxRetainedEvents {
		t.Fatalf("kept %d events", len(kept))
	}
}

func TestBrowserEventDelta(t *testing.T) {
	a, b, c := model.AgentEvent{Seq: 1}, model.AgentEvent{Seq: 2}, model.AgentEvent{Seq: 3}
	changed := b
	changed.Reason = "changed"
	for _, tc := range []struct {
		name    string
		history []model.AgentEvent
		keep    int
	}{
		{"unchanged", []model.AgentEvent{a, b}, 2},
		{"append", []model.AgentEvent{a, b, c}, 2},
		{"evict", []model.AgentEvent{b, c}, 1},
		{"gap", []model.AgentEvent{c}, 0},
		{"same sequence different content", []model.AgentEvent{a, changed}, 0},
		{"clear", nil, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			full := model.AgentStatus{AgentID: "agent", ReportEpoch: "epoch"}
			full.Events = []model.AgentEvent{a, b}
			first := browserEvent{Agents: []model.AgentStatus{full}}
			base := first.reduce(nil)
			full.Events = tc.history
			source := []model.AgentStatus{full}
			frame := browserEvent{Agents: source}
			next := frame.reduce(base)
			if frame.Delta[full.AgentID].EventsKeep != tc.keep ||
				!slices.Equal(frame.Agents[0].Events, tc.history[tc.keep:]) ||
				!slices.Equal(source[0].Events, tc.history) ||
				!slices.Equal(next[full.AgentID].events, tc.history) {
				t.Fatalf("delta %+v, events %+v", frame.Delta, frame.Agents[0].Events)
			}
		})
	}
}

func TestBrowserEventRouteBaseline(t *testing.T) {
	routes := map[model.ID][]model.Route{"net": {{Destination: "node"}}}
	status := model.AgentStatus{AgentID: "agent", ReportEpoch: "first"}
	status.Events = []model.AgentEvent{{Seq: 1}}
	status.LinkState = &model.LinkStateReport{RouteHash: "hash", Routes: routes}
	first := browserEvent{Agents: []model.AgentStatus{status}}
	base := first.reduce(nil)
	if len(first.Delta) != 0 {
		t.Fatal("first snapshot was reduced")
	}
	for _, tc := range []struct {
		name             string
		epoch            model.ID
		hash             string
		hasRoutes, reuse bool
	}{
		{"reuse", "first", "hash", true, true},
		{"new hash", "first", "other", true, false},
		{"missing hash", "first", "", true, false},
		{"clear", "first", "hash", false, false},
		{"agent restart", "second", "hash", true, false},
		{"unknown epoch", "", "hash", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := status
			s.ReportEpoch = tc.epoch
			s.LinkState = &model.LinkStateReport{RouteHash: tc.hash, Revision: 2}
			if tc.hasRoutes {
				s.LinkState.Routes = routes
			}
			frame := browserEvent{Agents: []model.AgentStatus{s}}
			next := frame.reduce(base)
			d := frame.Delta[s.AgentID]
			if d.ReuseRoutes != tc.reuse || (len(frame.Agents[0].LinkState.Routes) > 0) != (tc.hasRoutes && !tc.reuse) ||
				(len(s.LinkState.Routes) > 0) != tc.hasRoutes || frame.Agents[0].LinkState.Revision != 2 {
				t.Fatalf("incorrect route delta: %+v", frame)
			}
			if tc.epoch != status.ReportEpoch && d.EventsKeep != 0 {
				t.Fatal("retained history from a previous session")
			}
			if !tc.hasRoutes {
				refresh := browserEvent{Agents: []model.AgentStatus{status}}
				refresh.reduce(next)
				if refresh.Delta[s.AgentID].ReuseRoutes {
					t.Fatal("reused cleared routes")
				}
			}
		})
	}
	empty := browserEvent{}
	if len(empty.reduce(base)) != 0 {
		t.Fatal("removed agent still cached")
	}
}

// Exercise the actual SSE handler. A new stream must not inherit a previous
// connection's cursor, even with the same credentials.
func TestBrowserEventStreams(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	current, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	state, err := db.Update(current.Revision, func(s *model.State) error { *s = testutil.Topology(); return nil })
	if err != nil {
		t.Fatal(err)
	}
	const token = "browser-events-integration-test-token"
	s, err := New(db, Options{Password: "test-password-123", APIToken: token})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	id := state.Agents[0].ID
	report := model.AgentStatus{AgentID: id, ReportEpoch: testutil.ID(70)}
	report.Events = []model.AgentEvent{{Seq: 1, Kind: model.EventRoutes}}
	report.LinkState = &model.LinkStateReport{RouteHash: "abcd", Routes: map[model.ID][]model.Route{
		state.Networks[0].ID: {{Destination: state.Networks[0].Nodes[1].ID}},
	}}
	s.mu.Lock()
	s.statuses[id] = report
	s.mu.Unlock()
	server := httptest.NewServer(s)
	defer server.Close()
	client := server.Client()
	client.Timeout = 5 * time.Second
	for _, q := range []string{"?delta=1", "", "?delta=1"} {
		t.Run("events"+q, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/api/v1/events"+q, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatal(resp.Status)
			}
			reader := bufio.NewReader(resp.Body)
			for n := 0; n < 2; n++ {
				header, err := reader.ReadString('\n')
				if err != nil || header != "event: snapshot\n" {
					t.Fatalf("SSE header %q: %v", header, err)
				}
				data, err := reader.ReadBytes('\n')
				if err != nil {
					t.Fatal(err)
				}
				var frame browserEvent
				if err := json.Unmarshal(bytes.TrimPrefix(data, []byte("data: ")), &frame); err != nil {
					t.Fatal(err)
				}
				if sep, err := reader.ReadString('\n'); err != nil || sep != "\n" {
					t.Fatal("invalid SSE terminator")
				}
				if (frame.State != nil) != (n == 0) || len(frame.Agents) == 0 || frame.Agents[0].AgentID != id {
					t.Fatal("wrong state or agents")
				}
				a := frame.Agents[0]
				if n == 1 && q != "" {
					if frame.Delta[id] != (agentDelta{EventsKeep: 1, ReuseRoutes: true}) || a.Events != nil || a.LinkState.Routes != nil {
						t.Fatalf("bad delta %+v", frame.Delta)
					}
				} else if frame.Delta != nil || len(a.Events) != 1 || len(a.LinkState.Routes) != 1 {
					t.Fatal("missing full telemetry")
				}
			}
		})
	}
}

func TestBrowserEventBytes(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	net := testutil.ID(1)
	state := model.EmptyState()
	full := browserEvent{At: now, Revision: state.Revision, State: &state}
	for i := 0; i < 10; i++ {
		a := model.AgentStatus{AgentID: testutil.ID(10 + i), ReportEpoch: testutil.ID(30 + i), Connected: true, LastSeen: now}
		state.Agents = append(state.Agents, model.Agent{ID: a.AgentID, Name: fmt.Sprintf("agent-%d", i)})
		for j := 0; j < model.MaxRetainedEvents; j++ {
			a.Events = append(a.Events, model.AgentEvent{
				Seq: uint64(j + 1), At: now.Add(time.Duration(j-model.MaxRetainedEvents) * time.Second),
				NetworkID: net, EdgeID: testutil.ID(50 + j%8), LinkID: fmt.Sprintf("%016x", j),
				Kind: model.EventLinkSelected, Transport: model.TCP,
			})
		}
		var routes []model.Route
		for j := 0; j < 8; j++ {
			dest := testutil.ID(100 + (i+j+1)%10)
			routes = append(routes, model.Route{Destination: dest, NextHop: dest, Cost: 1})
		}
		a.LinkState = &model.LinkStateReport{RouteHash: fmt.Sprintf("%016x", i+1), Routes: map[model.ID][]model.Route{net: routes}}
		full.Agents = append(full.Agents, a)
	}
	size := func(frame browserEvent) int {
		data, err := json.Marshal(frame)
		if err != nil {
			t.Fatal(err)
		}
		return len("event: snapshot\ndata: \n\n") + len(data)
	}
	var prior map[model.ID]agentBaseline
	for _, step := range []string{"first", "steady", "one new event"} {
		if step == "one new event" {
			history := full.Agents[0].Events
			add := history[len(history)-1]
			add.Seq++
			add.At = now
			full.Agents[0].Events = retainEvents(history, []model.AgentEvent{add})
		}
		frame := full
		prior = frame.reduce(prior)
		before, after := size(full), size(frame)
		full.State = nil
		t.Logf("%s: %d -> %d bytes, %.2f%% saved", step, before, after, 100*float64(before-after)/float64(before))
		if step == "first" && before != after || step != "first" && after >= before {
			t.Fatal("unexpected snapshot size")
		}
		if step == "one new event" && (len(frame.Agents[0].Events) != 1 || frame.Delta[full.Agents[0].AgentID].EventsKeep != model.MaxRetainedEvents-1) {
			t.Fatal("expected one new event")
		}
	}
}

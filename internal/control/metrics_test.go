package control

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/store"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

func openMetricsTestServer(t *testing.T, enableMetrics bool) (*store.Store, *Server, model.State) {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	current, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	fixture := testutil.Topology()
	state, err := db.Update(current.Revision, func(s *model.State) error { *s = fixture; return nil })
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(db, Options{Version: "test-v1", Password: "test-password-123", Metrics: enableMetrics})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	return db, s, state
}

func TestMetricsDisabledSkipsMetering(t *testing.T) {
	_, s, state := openMetricsTestServer(t, false)
	aid := state.Agents[0].ID
	net := state.Networks[0]
	edge := net.EffectiveEdges()[0]

	now := time.Now()
	s.mu.Lock()
	s.recordMetricsLocked(aid, model.AgentReport{
		Links: []model.LinkStatus{{
			NetworkID: net.ID,
			EdgeID:    edge.ID,
			LinkID:    "link-a",
			Transport: edge.Transports[0],
			RXBytes:   100,
			TXBytes:   200,
		}},
		Events: []model.AgentEvent{{Seq: 1, At: now, Kind: model.EventLinkUp}},
	}, now)
	meterCount := len(s.meters)
	s.mu.Unlock()
	if meterCount != 0 {
		t.Fatalf("meters len = %d with Metrics=false, want 0", meterCount)
	}
}

func TestMetricsBaselineReconnectRestartAndPrune(t *testing.T) {
	db, s, state := openMetricsTestServer(t, true)
	aid := state.Agents[0].ID
	net := state.Networks[0]
	edge := net.EffectiveEdges()[0]
	tr := edge.Transports[0]
	key := LinkMetricKey{NetworkID: net.ID, EdgeID: edge.ID, Transport: tr}

	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	record := func(report model.AgentReport, at time.Time) {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.recordMetricsLocked(aid, report, at)
	}

	// 1. First report establishes baselines only (no link/event/counter totals).
	// Empty and attempt: LinkIDs are skipped.
	record(model.AgentReport{
		Links: []model.LinkStatus{
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: "", Transport: tr, RXBytes: 999},
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: model.AttemptLinkID("cand-1"), Transport: tr, RXBytes: 888},
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: "link-1", Transport: tr, RXBytes: 1000, TXBytes: 2000, Dropped: 5, MTUErrors: model.MTUErrors{MessageSize: 2}},
		},
		Events: []model.AgentEvent{
			{Seq: 1, At: t0.Add(-2 * time.Second), Kind: model.EventLinkUp},
			{Seq: 2, At: t0.Add(-1 * time.Second), Kind: model.EventLinkSelected},
		},
		Counters: map[string]uint64{
			"session_rebuilds":       10,
			"mux_resent_frames":      50,
			"session_retained_bytes": 4096, // gauge, ignored by monotonic counter meter
		},
		LinkState: &model.LinkStateReport{
			Counters: map[string]uint64{"spf_runs": 7, "route_apply_errors": 1},
		},
	}, t0)

	snap, err := s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	am := findAgentMetrics(t, snap, aid)
	if len(am.LinkTotals) != 0 {
		t.Fatalf("after baseline LinkTotals = %+v, want empty", am.LinkTotals)
	}
	if len(am.Events) != 0 {
		t.Fatalf("after baseline Events = %+v, want empty", am.Events)
	}
	if len(am.Counters) != 0 {
		t.Fatalf("after baseline Counters = %+v, want empty", am.Counters)
	}

	// 2. Reconnect replays old events + adds 1 new event and increments link-1.
	record(model.AgentReport{
		Links: []model.LinkStatus{
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: "link-1", Transport: tr, RXBytes: 1500, TXBytes: 2300, Dropped: 8, MTUErrors: model.MTUErrors{MessageSize: 3}},
		},
		Events: []model.AgentEvent{
			{Seq: 1, At: t0.Add(-2 * time.Second), Kind: model.EventLinkUp},
			{Seq: 2, At: t0.Add(-1 * time.Second), Kind: model.EventLinkSelected},
			{Seq: 3, At: t0.Add(time.Second), Kind: model.EventLinkDown},
			{Seq: 4, At: t0.Add(2 * time.Second), Kind: "custom_unlisted_kind"},
		},
		Counters: map[string]uint64{
			"session_rebuilds":  12,
			"mux_resent_frames": 55,
		},
		LinkState: &model.LinkStateReport{
			Counters: map[string]uint64{"spf_runs": 9, "route_apply_errors": 1},
		},
	}, t0.Add(10*time.Second))

	snap, err = s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	am = findAgentMetrics(t, snap, aid)
	if got := am.LinkTotals[key]; got != (LinkTotals{RXBytes: 500, TXBytes: 300, Dropped: 3, MTUErrors: 1}) {
		t.Fatalf("after delta LinkTotals = %+v, want {500 300 3 1}", got)
	}
	if am.Events[model.EventLinkDown] != 1 || am.Events["other"] != 1 || len(am.Events) != 2 {
		t.Fatalf("after reconnect Events = %+v, want link_down=1, other=1", am.Events)
	}
	if am.Counters["session_rebuilds"] != 2 || am.Counters["mux_resent_frames"] != 5 {
		t.Fatalf("after delta Counters = %+v, want session_rebuilds=2 mux_resent_frames=5", am.Counters)
	}
	if am.LinkStateCounters["spf_runs"] != 2 || am.LinkStateCounters["route_apply_errors"] != 0 {
		t.Fatalf("after delta LinkStateCounters = %+v, want spf_runs=2 route_apply_errors=0", am.LinkStateCounters)
	}

	// 3. Temporary filter drop for 5 minutes (< 10m TTL): link-1 absent then
	// reappears with higher counters -> only delta is added, not full value.
	record(model.AgentReport{}, t0.Add(5*time.Minute))
	record(model.AgentReport{
		Links: []model.LinkStatus{
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: "link-1", Transport: tr, RXBytes: 1700, TXBytes: 2400, Dropped: 8, MTUErrors: model.MTUErrors{MessageSize: 3}},
		},
	}, t0.Add(6*time.Minute))

	snap, err = s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	am = findAgentMetrics(t, snap, aid)
	if got := am.LinkTotals[key]; got != (LinkTotals{RXBytes: 700, TXBytes: 400, Dropped: 3, MTUErrors: 1}) {
		t.Fatalf("after 5m filter recovery LinkTotals = %+v, want {700 400 3 1}", got)
	}

	// 4. Agent restart: new LinkID adds full value, counter decrease treated as
	// reset, and restarted event Seq=1 at later timestamp is counted.
	tRestart := t0.Add(7 * time.Minute)
	record(model.AgentReport{
		Links: []model.LinkStatus{
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: "link-2", Transport: tr, RXBytes: 250, TXBytes: 150, Dropped: 2, MTUErrors: model.MTUErrors{MessageSize: 4}},
		},
		Events: []model.AgentEvent{
			{Seq: 1, At: tRestart, Kind: model.EventLinkUp},
		},
		Counters: map[string]uint64{
			"session_rebuilds": 3, // reset from 12 -> 3, adds 3
		},
		LinkState: &model.LinkStateReport{
			Counters: map[string]uint64{"spf_runs": 4}, // reset from 9 -> 4, adds 4
		},
	}, tRestart)

	snap, err = s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	am = findAgentMetrics(t, snap, aid)
	if got := am.LinkTotals[key]; got != (LinkTotals{RXBytes: 950, TXBytes: 550, Dropped: 5, MTUErrors: 5}) {
		t.Fatalf("after restart LinkTotals = %+v, want {950 550 5 5}", got)
	}
	if am.Events[model.EventLinkUp] != 1 {
		t.Fatalf("after restart EventLinkUp = %d, want 1", am.Events[model.EventLinkUp])
	}
	if am.Counters["session_rebuilds"] != 5 {
		t.Fatalf("after reset session_rebuilds = %d, want 5", am.Counters["session_rebuilds"])
	}
	if am.LinkStateCounters["spf_runs"] != 6 {
		t.Fatalf("after reset spf_runs = %d, want 6", am.LinkStateCounters["spf_runs"])
	}

	// 5. Stale LinkID pruning after > 10 minutes unseen.
	record(model.AgentReport{
		Links: []model.LinkStatus{
			{NetworkID: net.ID, EdgeID: edge.ID, LinkID: "link-2", Transport: tr, RXBytes: 250, TXBytes: 150, Dropped: 2, MTUErrors: model.MTUErrors{MessageSize: 4}},
		},
	}, t0.Add(17*time.Minute))
	s.mu.Lock()
	_, link1StillPresent := s.meters[aid].links["link-1"]
	_, link2StillPresent := s.meters[aid].links["link-2"]
	s.mu.Unlock()
	if link1StillPresent || !link2StillPresent {
		t.Fatalf("link pruning failed: link-1=%v link-2=%v, want false/true", link1StillPresent, link2StillPresent)
	}

	// 6. More than retainEvents's 200-event cap in one report are all counted.
	burstStart := t0.Add(18 * time.Minute)
	burst := make([]model.AgentEvent, 260)
	for i := range burst {
		burst[i] = model.AgentEvent{
			Seq:  uint64(i + 10),
			At:   burstStart.Add(time.Duration(i) * time.Millisecond),
			Kind: model.EventRoutes,
		}
	}
	record(model.AgentReport{Events: burst}, burstStart.Add(time.Second))
	snap, err = s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	am = findAgentMetrics(t, snap, aid)
	if am.Events[model.EventRoutes] != 260 {
		t.Fatalf("burst EventRoutes = %d, want 260", am.Events[model.EventRoutes])
	}

	// 7. Deleting an agent prunes its meter on Metrics().
	removedID := state.Agents[1].ID
	s.mu.Lock()
	s.meters[removedID] = newAgentMeter()
	s.mu.Unlock()
	_, err = db.Update(state.Revision, func(st *model.State) error {
		st.Agents = st.Agents[:1]
		st.Networks = nil
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	snap, err = s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	_, removedPresent := s.meters[removedID]
	s.mu.Unlock()
	if removedPresent {
		t.Fatal("deleted agent meter was not pruned")
	}
	// Disabled/removed edges are filtered out of LinkTotals snapshot.
	am = findAgentMetrics(t, snap, aid)
	if len(am.LinkTotals) != 0 {
		t.Fatalf("after removing networks LinkTotals = %+v, want empty", am.LinkTotals)
	}
}

func TestMetricsReportValidationErrorCounted(t *testing.T) {
	_, s, state := openMetricsTestServer(t, true)
	seed := make([]byte, 32)
	seed[0] = 1
	key := ed25519.NewKeyFromSeed(seed)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _, err := s.ca.IssueAgent(state.Agents[0].ID, csr)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(s.ca.PEM)
	block, _ := pem.Decode(certificate)
	cert := tls.Certificate{Certificate: [][]byte{block.Bytes}, PrivateKey: key}

	server := httptest.NewUnstartedServer(s)
	server.TLS, err = s.ca.ServerTLS([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	server.StartTLS()
	server.TLS.Certificates = nil
	defer server.Close()

	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}}}
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, _, err := websocket.Dial(ctx, strings.Replace(server.URL, "https://", "wss://", 1)+"/api/v1/agent/control", &websocket.DialOptions{
		HTTPClient:   &http.Client{Transport: tr},
		Subprotocols: []string{model.ControlSubprotocol},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseNow()

	var first model.ControlMessage
	if err := wsjson.Read(ctx, conn, &first); err != nil {
		t.Fatal(err)
	}
	// Send an invalid report (AppliedRevision > snapshot.Revision).
	if err := wsjson.Write(ctx, conn, model.ControlMessage{
		Type: "ack",
		Report: &model.AgentReport{
			Version:         "test",
			AppliedRevision: first.Snapshot.Revision + 99,
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Wait for the controller to close the connection after rejecting the report.
	var next model.ControlMessage
	_ = wsjson.Read(ctx, conn, &next)

	snap, err := s.Metrics()
	if err != nil {
		t.Fatal(err)
	}
	if snap.ReportErrors != 1 {
		t.Fatalf("ReportErrors = %d, want 1", snap.ReportErrors)
	}
}

func findAgentMetrics(t *testing.T, snap MetricsSnapshot, id model.ID) AgentMetrics {
	t.Helper()
	for _, a := range snap.Agents {
		if a.ID == id {
			return a
		}
	}
	t.Fatalf("agent %s not found in MetricsSnapshot (have %d)", id, len(snap.Agents))
	return AgentMetrics{}
}

func TestNormalizeEventKind(t *testing.T) {
	known := []string{
		model.EventLinkUp, model.EventLinkDown, model.EventLinkSelected,
		model.EventLinkDeselected, model.EventLinkHeld, model.EventLinkRecovered,
		model.EventEdgeDamped, model.EventMTUError, model.EventHandshakeFailed,
		model.EventRoutes, model.EventRoutingLoop,
	}
	for _, k := range known {
		if got := normalizeEventKind(k); got != k {
			t.Errorf("normalizeEventKind(%q) = %q, want %q", k, got, k)
		}
	}
	for _, unknown := range []string{"", "unknown_kind", fmt.Sprintf("dynamic_%d", 1)} {
		if got := normalizeEventKind(unknown); got != "other" {
			t.Errorf("normalizeEventKind(%q) = %q, want other", unknown, got)
		}
	}
}

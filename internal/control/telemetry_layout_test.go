package control

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/store"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

// The event counter keys Agents have sent, as released.
var (
	eventsV0213 = []string{"link_up", "link_down", "link_selected", "link_deselected", "link_held", "link_recovered", "edge_damped", "mtu_error", "handshake_failed", "routes", "other"}
	eventsV0214 = []string{"link_up", "link_down", "link_selected", "link_deselected", "link_held", "link_recovered", "edge_damped", "mtu_error", "handshake_failed", "routes", "routing_loop", "other"}
)

// events is a JSON object of event counters with keys, each counting n.
func events(keys []string, n uint64) map[string]uint64 {
	m := map[string]uint64{}
	for _, k := range keys {
		m[k] = n
	}
	return m
}

// Event counters of v0.2.13 and later Agents, with routing loops apart, and
// of v0.2.14 Agents, with routing loops among them, are both taken and read
// the same; any other set of keys is dropped with the reason, the rest of
// the telemetry kept.
func TestTelemetryEventLayouts(t *testing.T) {
	if len(model.EventKinds) != len(eventsV0213) {
		t.Fatalf("model.EventKinds has %d kinds, v0.2.13 Agents send %d: controllers up to v0.2.14 drop such an Agent", len(model.EventKinds), len(eventsV0213))
	}
	for i, k := range eventsV0213 {
		if model.EventKinds[i] != k {
			t.Fatalf("model.EventKinds[%d] = %q, v0.2.13 has %q", i, model.EventKinds[i], k)
		}
	}
	edges := map[[2]model.ID]model.Edge{{}: {Transports: []model.Transport{""}}}
	link := model.LinkCounters{RX: 5}
	parse := func(raw string) *model.ProcessTelemetry {
		var tel model.ProcessTelemetry
		if err := json.Unmarshal([]byte(raw), &tel); err != nil {
			t.Fatal(err)
		}
		tel.Links = []model.LinkCounters{link}
		return &tel
	}
	encode := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for _, c := range []struct {
		name  string
		raw   string
		loops uint64
	}{
		{"v0.2.13", `{"events":` + encode(events(eventsV0213, 2)) + `}`, 0},
		{"this version", `{"events":` + encode(events(eventsV0213, 2)) + `,"routing_loop_events":7}`, 7},
		{"v0.2.14", `{"events":` + encode(events(eventsV0214, 2)) + `}`, 2},
	} {
		got, problems := cleanTelemetry(parse(c.raw), edges)
		if len(problems) != 0 || len(got.Links) != 1 {
			t.Fatalf("%s: dropped %v", c.name, problems)
		}
		if len(got.Events) != len(eventsV0214) || got.Events[model.EventRoutingLoop] != c.loops || got.Events["other"] != 2 {
			t.Fatalf("%s: events %v, want routing_loop %d among %d kinds", c.name, got.Events, c.loops, len(eventsV0214))
		}
	}
	for _, keys := range [][]string{eventsV0213[1:], append(eventsV0214, "made_up"), append(eventsV0213[1:], "made_up")} {
		got, problems := cleanTelemetry(parse(`{"events":`+encode(events(keys, 1))+`}`), edges)
		if got.Events != nil || len(problems) != 1 || !strings.Contains(problems[0], "event counters") || len(got.Links) != 1 {
			t.Fatalf("%d keys: events %v, problems %v, links %d", len(keys), got.Events, problems, len(got.Links))
		}
	}
}

// syncBuffer is a log destination for a controller's goroutines.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// controlTest is a controller serving the test topology, and an Agent's
// control connection to it.
type controlTest struct {
	s     *Server
	db    *store.Store
	state model.State
	log   *syncBuffer
	dial  func() *websocket.Conn
	ctx   context.Context
}

func newControlTest(t *testing.T) *controlTest {
	t.Helper()
	db, err := store.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	current, _ := db.Read()
	fixture := testutil.Topology()
	state, err := db.Update(current.Revision, func(s *model.State) error { *s = fixture; return nil })
	if err != nil {
		t.Fatal(err)
	}
	log := &syncBuffer{}
	s, err := New(db, Options{Password: "test-password-123", Logger: slog.New(slog.NewTextHandler(log, nil))})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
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
	t.Cleanup(server.Close)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}}}
	t.Cleanup(tr.CloseIdleConnections)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	c := &controlTest{s: s, db: db, state: state, log: log, ctx: ctx}
	c.dial = func() *websocket.Conn {
		t.Helper()
		conn, _, err := websocket.Dial(ctx, strings.Replace(server.URL, "https://", "wss://", 1)+"/api/v1/agent/control", &websocket.DialOptions{HTTPClient: &http.Client{Transport: tr}, Subprotocols: []string{model.ControlSubprotocol}})
		if err != nil {
			t.Fatal(err)
		}
		return conn
	}
	return c
}

// read returns the next message of a type in types.
func (c *controlTest) read(t *testing.T, conn *websocket.Conn, types ...string) model.ControlMessage {
	t.Helper()
	for {
		var m model.ControlMessage
		if err := wsjson.Read(c.ctx, conn, &m); err != nil {
			t.Fatal(err)
		}
		for _, want := range types {
			if m.Type == want {
				return m
			}
		}
	}
}

// ack sends a full report of revision with telemetry and waits for the
// controller to take it.
func (c *controlTest) ack(t *testing.T, conn *websocket.Conn, revision uint64, telemetry *model.ProcessTelemetry) model.AgentStatus {
	t.Helper()
	sent := time.Now()
	if err := wsjson.Write(c.ctx, conn, model.ControlMessage{Type: "ack", Report: &model.AgentReport{Version: "test", AppliedRevision: revision, Telemetry: telemetry}}); err != nil {
		t.Fatal(err)
	}
	for {
		c.s.mu.Lock()
		status := c.s.statuses[c.state.Agents[0].ID]
		c.s.mu.Unlock()
		if status.ReportedAt.After(sent) && status.AppliedRevision == revision {
			return status
		}
		if c.ctx.Err() != nil {
			t.Fatalf("the controller took no report of revision %d: %v", revision, c.ctx.Err())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// Telemetry that does not check out is dropped with one warning that names
// the Agent and why, while the report is taken and the control connection
// keeps carrying configuration; v0.2.14 event counters are taken.
func TestInvalidTelemetryKeepsTheConnection(t *testing.T) {
	c := newControlTest(t)
	conn := c.dial()
	defer conn.CloseNow()
	first := c.read(t, conn, "config")
	revision := first.Snapshot.Revision
	bad := &model.ProcessTelemetry{Events: events(append(eventsV0214, "made_up"), 1)}
	for range 3 {
		status := c.ack(t, conn, revision, bad)
		if !status.Connected || status.Telemetry == nil || status.Telemetry.Events != nil {
			t.Fatalf("status after invalid telemetry: connected %v, telemetry %+v", status.Connected, status.Telemetry)
		}
	}
	id := string(c.state.Agents[0].ID)
	if n := strings.Count(c.log.String(), "dropped part of an Agent's telemetry"); n != 1 || !strings.Contains(c.log.String(), "agent_id="+id) || !strings.Contains(c.log.String(), "event counters have 13 kinds") {
		t.Fatalf("%d warnings for three reports with the same problem:\n%s", n, c.log.String())
	}
	status := c.ack(t, conn, revision, &model.ProcessTelemetry{Events: events(eventsV0214, 3)})
	if status.Telemetry == nil || status.Telemetry.Events[model.EventRoutingLoop] != 3 {
		t.Fatalf("v0.2.14 telemetry not taken: %+v", status.Telemetry)
	}
	state, err := c.db.Update(c.state.Revision, func(s *model.State) error {
		s.Agents[1].Endpoints[0].ExpiresAt = time.Now().UTC().Add(time.Minute)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	c.s.notify()
	if update := c.read(t, conn, "config", "config_delta"); update.Type == "config" && update.Snapshot.Revision != state.Revision || update.Type == "config_delta" && update.Delta == nil {
		t.Fatalf("configuration after invalid telemetry: %+v", update)
	}
}

// The controller logs, with the Agent's ID, why a control connection ended:
// a message it does not take, at Warn, and the Agent going away, at Info.
func TestClosedControlConnectionIsLogged(t *testing.T) {
	c := newControlTest(t)
	id := string(c.state.Agents[0].ID)
	conn := c.dial()
	c.read(t, conn, "config")
	if err := wsjson.Write(c.ctx, conn, model.ControlMessage{Type: "made_up"}); err != nil {
		t.Fatal(err)
	}
	wait := func(want string) {
		t.Helper()
		for !strings.Contains(c.log.String(), want) {
			if c.ctx.Err() != nil {
				t.Fatalf("no %q in the log:\n%s", want, c.log.String())
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	wait(`level=WARN msg="closed an Agent's control connection" agent_id=` + id + ` reason="unknown control message \"made_up\""`)
	conn.CloseNow()
	conn = c.dial()
	c.read(t, conn, "config")
	conn.Close(websocket.StatusNormalClosure, "")
	wait(`level=INFO msg="an Agent's control connection ended" agent_id=` + id)
}

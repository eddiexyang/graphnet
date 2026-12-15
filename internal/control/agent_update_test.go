package control

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/store"
)

func TestUpdateAllAgentsQueuesEligibleAndUsesBundledAssets(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "controller.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	assetsDir := t.TempDir()
	version := "v9.9.9"
	binary := []byte("graphnet-bundled-release-binary")
	assetPath := filepath.Join(assetsDir, version, runtime.GOOS+"-"+runtime.GOARCH)
	if err := os.MkdirAll(filepath.Dir(assetPath), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(assetPath, binary, 0755); err != nil {
		t.Fatal(err)
	}

	apiToken := "0123456789abcdef0123456789abcdef"
	srv, err := New(db, Options{
		Version:             version,
		Password:            "strong-admin-password-123",
		APIToken:            apiToken,
		UpdateDirectory:     t.TempDir(),
		AgentAssetDirectory: assetsDir,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Make GitHub metadata endpoint immediately fail so Latest must use bundled assets.
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "blocked", http.StatusBadGateway)
	}))
	down.Close()
	srv.releases.Client = &http.Client{
		Transport: &http.Transport{},
		Timeout:   200 * time.Millisecond,
	}
	// Pre-populate bundled fallback by pointing to closed local server via custom transport.
	srv.releases.Client.Transport = roundTripperFunc(func(r *http.Request) (*http.Response, error) {
		return http.DefaultTransport.RoundTrip(mustRewriteRequest(r, down.URL))
	})

	idA, idB, idC := model.NewID(), model.NewID(), model.NewID()
	cur, err := db.Read()
	if err != nil {
		t.Fatal(err)
	}
	cur, err = db.Update(cur.Revision, func(s *model.State) error {
		for _, item := range []struct {
			id   model.ID
			name string
		}{{idA, "agent-a"}, {idB, "agent-b"}, {idC, "agent-c"}} {
			pub, _, _ := ed25519.GenerateKey(rand.Reader)
			s.Agents = append(s.Agents, model.Agent{ID: item.id, Name: item.name, PublicKey: pub, ListenPort: 24752})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	srv.mu.Lock()
	srv.statuses[idA] = model.AgentStatus{
		AgentID: idA, Connected: true, LastSeen: now,
		AgentReport: model.AgentReport{
			Version: "v0.2.3",
			Update:  &model.UpdateStatus{Managed: true, OS: runtime.GOOS, Arch: runtime.GOARCH},
		},
	}
	srv.statuses[idB] = model.AgentStatus{
		AgentID: idB, Connected: true, LastSeen: now,
		AgentReport: model.AgentReport{
			Version: "v0.2.3",
			Update:  &model.UpdateStatus{Managed: true, OS: runtime.GOOS, Arch: runtime.GOARCH},
		},
	}
	srv.statuses[idC] = model.AgentStatus{
		AgentID: idC, Connected: true, LastSeen: now,
		AgentReport: model.AgentReport{
			Version: version,
			Update:  &model.UpdateStatus{Managed: true, OS: runtime.GOOS, Arch: runtime.GOARCH},
		},
	}
	srv.mu.Unlock()

	doBatch := func(rev uint64) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]any{"source": "server", "version": version})
		req := httptest.NewRequest("POST", "/api/v1/agents/update", bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+apiToken)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("If-Match", `"`+strconv.FormatUint(rev, 10)+`"`)
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		return rec
	}

	rec := doBatch(cur.Revision)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/v1/agents/update status=%d body=%s", rec.Code, rec.Body.String())
	}
	var next model.State
	if err := json.Unmarshal(rec.Body.Bytes(), &next); err != nil {
		t.Fatal(err)
	}
	queued := map[model.ID]bool{}
	for _, a := range next.Agents {
		if a.Update != nil {
			queued[a.ID] = true
			if a.Update.Source != "server" || a.Update.Asset.Version != version {
				t.Fatalf("unexpected update queued for %s: %+v", a.Name, a.Update)
			}
		}
	}
	if !queued[idA] || !queued[idB] || queued[idC] {
		t.Fatalf("queued=%v, want only agent-a and agent-b", queued)
	}

	// Second call while pending must report 409 no eligible agents.
	rec2 := doBatch(next.Revision)
	if rec2.Code != http.StatusConflict {
		t.Fatalf("second batch status=%d body=%s, want 409", rec2.Code, rec2.Body.String())
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustRewriteRequest(r *http.Request, target string) *http.Request {
	c := r.Clone(r.Context())
	req, err := http.NewRequestWithContext(r.Context(), r.Method, target+r.URL.RequestURI(), r.Body)
	if err != nil {
		panic(err)
	}
	c.URL = req.URL
	c.Host = req.Host
	return c
}

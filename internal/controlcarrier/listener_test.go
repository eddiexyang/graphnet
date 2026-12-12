package controlcarrier_test

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/controlcarrier"
)

func TestPlainHTTPReachesNoApplicationHandler(t *testing.T) {
	certificateServer := httptest.NewTLSServer(http.NotFoundHandler())
	defer certificateServer.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var reached atomic.Int64
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			reached.Add(1)
		}
		w.WriteHeader(http.StatusTeapot)
	})
	server := controlcarrier.NewServer(listener, handler, nil, certificateServer.TLS)
	done := make(chan error, 1)
	go func() { done <- server.Serve() }()
	t.Cleanup(func() {
		server.Close()
		if err := <-done; !controlcarrier.Closed(err) {
			t.Error(err)
		}
		server.Wait()
	})
	client := &http.Client{Timeout: 3 * time.Second}
	defer client.CloseIdleConnections()
	for _, path := range []string{
		"/",
		"/assets/binary",
		"/api/v1/enroll",
		"/api/v1/agent/challenge",
		"/api/v1/agent/control",
		"/api/v1/agent/registration",
		"/api/v1/agent/update/latest",
		"/api/v1/agent/update/download/123",
		"/api/v1/state",
		"/api/v1/login",
	} {
		response, err := client.Get("http://" + listener.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUpgradeRequired {
			t.Errorf("%s: status=%d, want %d", path, response.StatusCode, http.StatusUpgradeRequired)
		}
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("plaintext requests reached application handler %d times", n)
	}

	secure := certificateServer.Client()
	defer secure.CloseIdleConnections()
	response, err := secure.Get("https://" + listener.Addr().String() + "/api/private")
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusTeapot {
		t.Fatal("existing TLS handler stopped working")
	}

	// Nil tunnelHandler fails closed to 404 instead of exposing the direct handler.
	roots := certificateServer.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	tunnelClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13},
			DialContext:     controlcarrier.DialContext("websocket", roots, "127.0.0.1"),
		},
	}
	defer tunnelClient.CloseIdleConnections()
	tunnelResp, err := tunnelClient.Get("https://" + listener.Addr().String() + "/api/private")
	if err != nil {
		t.Fatal(err)
	}
	tunnelResp.Body.Close()
	if tunnelResp.StatusCode != http.StatusNotFound {
		t.Fatalf("nil tunnel handler status=%d, want 404", tunnelResp.StatusCode)
	}
}

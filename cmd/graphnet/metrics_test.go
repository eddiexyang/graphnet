package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestServerMetricsListenHTTPAndShutdown(t *testing.T) {
	// Reserve two free loopback ports then release them for the server.
	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctrlAddr := l1.Addr().String()
	l1.Close()

	l2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metricsAddr := l2.Addr().String()
	l2.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	t.Setenv("GRAPHNET_ADMIN_PASSWORD", "test-password-123")
	done := make(chan error, 1)
	go func() {
		done <- runServerContext(ctx, []string{
			"--http",
			"--listen", ctrlAddr,
			"--data-dir", t.TempDir(),
			"--metrics-listen", metricsAddr,
		})
	}()

	var body string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get("http://" + metricsAddr + "/metrics")
		if err == nil {
			raw, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				body = string(raw)
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	if !strings.Contains(body, "graphnet_metrics_source_up 1") {
		t.Fatalf("expected graphnet_metrics_source_up 1 in /metrics, got:\n%s", body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runServerContext returned error on shutdown: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("server did not shut down in time")
	}
}

func TestServerMetricsListenConflictFailsFast(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()

	l1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctrlAddr := l1.Addr().String()
	l1.Close()

	t.Setenv("GRAPHNET_ADMIN_PASSWORD", "test-password-123")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	err = runServerContext(ctx, []string{
		"--http",
		"--listen", ctrlAddr,
		"--data-dir", t.TempDir(),
		"--metrics-listen", busy.Addr().String(),
	})
	if err == nil {
		t.Fatal("expected error when --metrics-listen address is already in use")
	}
}

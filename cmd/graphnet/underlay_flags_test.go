package main

import (
	"context"
	"flag"
	"io"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"syscall"
	"testing"
)

// agent run and agent service install take --fwmark and --bind-interface,
// or GRAPHNET_FWMARK and GRAPHNET_BIND_INTERFACE; each only on its
// platforms. An installed service runs the Agent with them.
func TestUnderlayFlags(t *testing.T) {
	parse := func(args ...string) (string, error) {
		fs := flag.NewFlagSet("test", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		f := addUnderlayFlags(fs)
		if err := fs.Parse(args); err != nil {
			return "", err
		}
		options, err := f.options()
		return strings.Join(options.Args(), " "), err
	}
	mark, bind := "--fwmark 0xca6c", "--bind-interface auto"
	for _, tc := range []struct {
		args []string
		env  map[string]string
		want string
		ok   bool
	}{
		{nil, nil, "", true},
		{[]string{"--fwmark", "51820"}, nil, mark, runtime.GOOS == "linux"},
		{nil, map[string]string{"GRAPHNET_FWMARK": "0xca6c"}, mark, runtime.GOOS == "linux"},
		{[]string{"--fwmark", "0"}, nil, "", false},
		{[]string{"--bind-interface", "auto"}, nil, bind, runtime.GOOS == "darwin" || runtime.GOOS == "windows"},
		{nil, map[string]string{"GRAPHNET_BIND_INTERFACE": "auto"}, bind, runtime.GOOS == "darwin" || runtime.GOOS == "windows"},
		{[]string{"--bind-interface", "en0\x01"}, nil, "", false},
	} {
		for k, v := range tc.env {
			t.Setenv(k, v)
		}
		got, err := parse(tc.args...)
		if (err == nil) != tc.ok || (tc.ok && got != tc.want) {
			t.Errorf("%v %v: %q, %v", tc.args, tc.env, got, err)
		}
		for k := range tc.env {
			t.Setenv(k, "")
		}
	}

	dir := filepath.Join(t.TempDir(), "data")
	c, err := serviceConfig("agent", "graphnet-test", "/usr/bin/graphnet", dir, "", "", "--fwmark", "0xca6c")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"agent", "service", "run", "--service-name", "graphnet-test", "--data-dir", dir, "--fwmark", "0xca6c"}
	if !reflect.DeepEqual(c.Arguments, want) {
		t.Fatalf("service arguments %q", c.Arguments)
	}
	if _, err := serviceConfig("agent", "graphnet-test", "/usr/bin/graphnet", dir, "", "", "--bind-interface", "a$b"); err == nil {
		t.Fatal("service accepted an argument its supervisor would expand")
	}
	if err := runManagedService("agent", []string{"status", "--fwmark", "1"}); err == nil || !strings.Contains(err.Error(), "--fwmark applies only to service installation") {
		t.Fatalf("status with --fwmark: %v", err)
	}
	// A bad value stops agent run before it opens anything.
	if err := runAgentContext(context.Background(), []string{"run", "--data-dir", dir, "--fwmark", "0x0"}); err == nil || !strings.Contains(err.Error(), "nonzero") {
		t.Fatalf("agent run with --fwmark 0x0: %v", err)
	}
}

// With a mark or a bound interface, the Agent's sockets take the policy's
// control and names are resolved by the Go resolver, whose DNS sockets take
// it too; without either, there are no hooks and net.DefaultResolver
// resolves names.
func TestUnderlayHooks(t *testing.T) {
	if hooks, ok := underlayHooks(nil); ok || hooks.GoResolver || hooks.Control != nil {
		t.Fatalf("hooks without a policy: %+v, %v", hooks, ok)
	}
	called := false
	hooks, ok := underlayHooks(func(string, string, syscall.RawConn) error { called = true; return nil })
	if !ok || !hooks.GoResolver || hooks.Control == nil {
		t.Fatalf("hooks with a policy: %+v, %v", hooks, ok)
	}
	if hooks.Control("udp4", "127.0.0.1:53", nil); !called {
		t.Fatal("the hooks do not run the policy's control")
	}
}

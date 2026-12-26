//go:build linux

package testutil

import (
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// CoreSocketLimits sets the host's net.core.rmem_max and wmem_max to limit
// for the rest of the test, and puts back what they were when it ends.
//
// Both are global: a network namespace sees the host's values and cannot set
// them. Tests in other processes, as go test runs packages side by side, may
// set them too, so each holds an exclusive lock on a file in the user cache
// directory from before it reads them until it has put them back. A test that
// sets them waits for one that has. Setting them needs root; without it the
// test is skipped.
func CoreSocketLimits(t testing.TB, limit int) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("setting the host's socket buffer limits needs root")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(cache, "graphnet-test")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	lock, err := os.OpenFile(filepath.Join(dir, "core-socket-limits.lock"), os.O_CREATE|os.O_RDWR, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		lock.Close()
		t.Fatal(err)
	}
	names := []string{"rmem_max", "wmem_max"}
	path := func(name string) string { return "/proc/sys/net/core/" + name }
	original := map[string][]byte{}
	for _, name := range names {
		raw, err := os.ReadFile(path(name))
		if err != nil {
			lock.Close()
			t.Fatal(err)
		}
		original[name] = raw
	}
	t.Cleanup(func() {
		for _, name := range names {
			// Another test that changed them meanwhile did not wait.
			if raw, err := os.ReadFile(path(name)); err == nil && string(raw) != strconv.Itoa(limit)+"\n" {
				t.Errorf("net.core.%s changed to %s during the test", name, raw)
			}
			if err := os.WriteFile(path(name), original[name], 0); err != nil {
				t.Errorf("putting back net.core.%s: %v", name, err)
			}
		}
		lock.Close() // releases the lock
	})
	for _, name := range names {
		if err := os.WriteFile(path(name), []byte(strconv.Itoa(limit)), 0); err != nil {
			t.Fatalf("net.core.%s = %d: %v", name, limit, err)
		}
	}
}

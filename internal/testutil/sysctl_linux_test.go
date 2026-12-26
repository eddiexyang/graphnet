//go:build linux

package testutil

import (
	"bufio"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

const holderEnv = "GRAPHNET_CORE_LIMITS_HOLDER"

// coreLimit reads net.core.name.
func coreLimit(t *testing.T, name string) int {
	t.Helper()
	raw, err := os.ReadFile("/proc/sys/net/core/" + name)
	if err != nil {
		t.Fatal(err)
	}
	limit, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	return limit
}

// A test in another process that sets the limits waits until one that set
// them has put them back: the first keeps its values for its whole run, and
// both leave the host's values as they found them.
func TestCoreSocketLimitsWaitForAnotherProcess(t *testing.T) {
	const first, second = 16 << 20, 20 << 20
	if os.Getenv(holderEnv) != "" {
		// The first test: it holds the limits for a second and checks, as
		// CoreSocketLimits does when it ends, that nobody changed them.
		CoreSocketLimits(t, first)
		os.Stdout.WriteString("held\n")
		time.Sleep(time.Second)
		return
	}
	if os.Geteuid() != 0 {
		t.Skip("setting the host's socket buffer limits needs root")
	}
	host := coreLimit(t, "rmem_max")
	holder := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	holder.Env = append(os.Environ(), holderEnv+"=1")
	stdout, err := holder.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	holder.Stderr = holder.Stdout
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(stdout)
	var output []string
	for lines.Scan() {
		output = append(output, lines.Text())
		if lines.Text() == "held" {
			break
		}
	}
	held := time.Now()
	done := make(chan error, 1)
	go func() {
		for lines.Scan() {
			output = append(output, lines.Text())
		}
		done <- holder.Wait()
	}()

	t.Run("second", func(t *testing.T) {
		CoreSocketLimits(t, second)
		if waited := time.Since(held); waited < 900*time.Millisecond {
			t.Errorf("the second test set the limits %v after the first took them for a second", waited)
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("the first test failed: %v\n%s", err, strings.Join(output, "\n"))
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the first test did not end")
		}
		if got := coreLimit(t, "rmem_max"); got != second {
			t.Fatalf("rmem_max %d, want %d", got, second)
		}
	})
	if got := coreLimit(t, "rmem_max"); got != host {
		t.Fatalf("rmem_max %d after both, want the host's %d", got, host)
	}
}

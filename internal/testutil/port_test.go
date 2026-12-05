package testutil

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// Two live test processes taking ports at once never take the same one.
func TestAgentPortAcrossProcesses(t *testing.T) {
	const count = 200
	if os.Getenv("GRAPHNET_PORT_CHILD") != "" {
		var taken []string
		for range count {
			taken = append(taken, strconv.Itoa(int(AgentPort(t))))
		}
		os.Stdout.WriteString("PORTS " + strings.Join(taken, " ") + "\n")
		// It keeps its ports until the parent took its own.
		io.Copy(io.Discard, os.Stdin)
		return
	}
	if runtime.GOOS == "windows" {
		t.Skip("ports are kept apart only within a process on Windows")
	}
	child := exec.Command(os.Args[0], "-test.run=^TestAgentPortAcrossProcesses$")
	child.Env = append(os.Environ(), "GRAPHNET_PORT_CHILD=1")
	stdin, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	mine := map[string]bool{}
	for range count {
		mine[strconv.Itoa(int(AgentPort(t)))] = true
	}
	var line string
	for scanner := bufio.NewScanner(stdout); scanner.Scan(); {
		if rest, ok := strings.CutPrefix(scanner.Text(), "PORTS "); ok {
			line = rest
			break
		}
	}
	stdin.Close()
	go io.Copy(io.Discard, stdout)
	if err := child.Wait(); err != nil || line == "" {
		t.Fatalf("child: %v, ports %q", err, line)
	}
	for _, port := range strings.Fields(line) {
		if mine[port] {
			t.Fatalf("both processes took port %s", port)
		}
	}
}

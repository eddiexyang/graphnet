package main

import (
	"os"
	"path/filepath"
	"strings"
)

// Rename every thread: threads the runtime starts later copy the name of the
// thread that creates them, and ps and btop show the main thread's.
func init() {
	name := processName(os.Args[1:])
	if name == "" {
		return
	}
	tasks, _ := filepath.Glob("/proc/self/task/*/comm")
	for _, comm := range tasks {
		_ = os.WriteFile(comm, []byte(name), 0)
	}
}

// processName names the long-running commands, so the controller and an
// Agent on the same host tell apart in ps, top and btop. The kernel keeps
// at most 15 bytes of it.
func processName(args []string) string {
	if len(args) == 0 {
		return ""
	}
	sub := ""
	if len(args) > 1 {
		sub = args[1]
	}
	switch {
	case args[0] == "server" && (sub == "" || strings.HasPrefix(sub, "-")):
		return "graphnet-server"
	case args[0] == "agent" && (sub == "" || sub == "run" || strings.HasPrefix(sub, "-")):
		return "graphnet-agent"
	}
	return ""
}

//go:build linux

package gateway

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/eddiexyang/graphnet/internal/model"
)

// inNamespace runs the calling test again in a new network namespace, whose
// firewall it may change; it returns true in that run.
func inNamespace(t *testing.T) bool {
	t.Helper()
	if os.Getenv("GRAPHNET_NETNS_TEST") == t.Name() {
		return true
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for a network namespace and nft")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Fatal("gateway rules need nft")
	}
	cmd := exec.Command(os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
	cmd.Env = append(os.Environ(), "GRAPHNET_NETNS_TEST="+t.Name())
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "--- PASS") {
		t.Fatalf("in a network namespace: %v\n%s", err, out)
	}
	t.Logf("in a network namespace:\n%s", out)
	return false
}

// Only SNAT installs rules: a gateway of subnets that are all off has no
// table, and one with SNAT forwards and masquerades its subnets, leaving out
// an off subnet within them. Going back to off removes the table.
func TestLinuxGatewayRulesOnlyForSNAT(t *testing.T) {
	if !inNamespace(t) {
		return
	}
	id := model.ID("0123456789abcdef0123456789abcdef")
	overlay := netip.MustParsePrefix("100.96.0.0/24")
	off := Entry{Interface: "gn3456789abcdef", Overlay: overlay, Subnet: netip.MustParsePrefix("198.51.100.0/25"), Mode: model.GatewayOff}
	snat := Entry{Interface: "gn3456789abcdef", Overlay: overlay, Subnet: netip.MustParsePrefix("198.51.100.0/24"), Mode: model.GatewaySNAT}
	table := func() string {
		out, err := exec.Command("nft", "list", "table", "inet", "graphnet_"+string(id)).CombinedOutput()
		if err != nil {
			return ""
		}
		return string(out)
	}
	var m Manager
	ctx := context.Background()

	if err := m.Apply(ctx, id, []Entry{off}); err != nil {
		t.Fatal(err)
	}
	if got := table(); got != "" {
		t.Fatalf("an off subnet installed rules:\n%s", got)
	}

	if err := m.Apply(ctx, id, []Entry{off, snat}); err != nil {
		t.Fatal(err)
	}
	rules := table()
	for _, want := range []string{
		`iifname "gn3456789abcdef" ip daddr 198.51.100.0/24 accept`,
		`ip daddr 198.51.100.0/24 ip daddr != 100.96.0.0/24 masquerade`,
		`iifname "gn3456789abcdef" ip daddr 198.51.100.0/25 return`,
		`ip daddr 198.51.100.0/25 ip daddr != 100.96.0.0/24 return`,
	} {
		if !strings.Contains(rules, want) {
			t.Fatalf("SNAT rules lack %q:\n%s", want, rules)
		}
	}
	if strings.Contains(rules, "198.51.100.0/25 ip daddr != 100.96.0.0/24 masquerade") || strings.Contains(rules, "198.51.100.0/25 accept") {
		t.Fatalf("the off subnet is forwarded or masqueraded:\n%s", rules)
	}

	if err := m.Apply(ctx, id, []Entry{off}); err != nil {
		t.Fatal(err)
	}
	if got := table(); got != "" {
		t.Fatalf("off again left rules:\n%s", got)
	}
}

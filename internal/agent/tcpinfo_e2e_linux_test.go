package agent

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// inNS runs a command in node n's network namespace and returns its output.
func (l *e2eLab) inNS(t *testing.T, n string, args ...string) string {
	t.Helper()
	var out []byte
	e2eMust(t, e2eInNS(l.ns[n], func() (err error) {
		out, err = exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return err
	}))
	return string(out)
}

// metric reads one sample of the controller's Prometheus metrics: the value
// of name whose labels include all of labels, and whether there is one.
func (l *e2eLab) metric(t *testing.T, name string, labels map[string]string) (float64, bool) {
	t.Helper()
	resp, err := l.client.Get("http://" + e2eCtl + ":" + e2eMetricsPort + "/metrics")
	e2eMust(t, err)
	defer resp.Body.Close()
	lines := bufio.NewScanner(resp.Body)
	lines.Buffer(make([]byte, 1<<20), 1<<20)
	for lines.Scan() {
		line := lines.Text()
		if !strings.HasPrefix(line, name+"{") {
			continue
		}
		match := true
		for k, v := range labels {
			if !strings.Contains(line, fmt.Sprintf("%s=%q", k, v)) {
				match = false
				break
			}
		}
		if !match {
			continue
		}
		value, err := strconv.ParseFloat(line[strings.LastIndexByte(line, ' ')+1:], 64)
		e2eMust(t, err)
		return value, true
	}
	return 0, false
}

// live keeps a view of the controller's events open, so Agents report
// changed metrics every few seconds, until the test ends.
func (l *e2eLab) live(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, err := http.NewRequestWithContext(ctx, "GET", "https://"+e2eCtl+":8443/api/v1/events", nil)
	e2eMust(t, err)
	req.Header.Set("Authorization", "Bearer "+l.token)
	resp, err := (&http.Client{Transport: l.client.Transport}).Do(req)
	e2eMust(t, err)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("live events: %s", resp.Status)
	}
	go io.Copy(io.Discard, resp.Body)
	t.Cleanup(func() { cancel(); resp.Body.Close() })
}

var nftPackets = regexp.MustCompile(`counter packets (\d+)`)

// Loss on the path of a Link carried by TCP shows in the kernel's counts of
// the Link's connection: b drops every 20th data packet c sends it, and the
// segments c's end of the b-c Link retransmitted rise by at least as many,
// while the Link's probe loss stays 0, as the kernel retransmits what was
// lost. Either end may have dialed the Link; both count.
func TestTCPLinkLossShowsInKernelCounters(t *testing.T) {
	if testing.Short() {
		t.Skip("real TUN end-to-end test")
	}
	if os.Geteuid() != 0 {
		t.Skip("needs root for network namespaces and TUN devices")
	}
	if _, err := exec.LookPath("nft"); err != nil {
		t.Fatal("dropping every 20th packet needs nft")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	bin := e2eBuild(t, root, filepath.Join(t.TempDir(), "graphnet"))
	for _, dialer := range []string{"c", "b"} {
		t.Run(dialer+" dials", func(t *testing.T) {
			lab := newE2ELab(t, map[string]string{"ctl": bin, "a": bin, "b": bin, "c": bin})
			// The other end cannot reach its peer's listening port, so the
			// b-c Link is the dialer's.
			other := map[string]string{"b": "c", "c": "b"}[dialer]
			lab.inNS(t, other, "iptables", "-A", "OUTPUT", "-p", "tcp", "-d", e2eV4[dialer], "--dport", strconv.Itoa(e2ePort), "-j", "REJECT")
			lab.configure(t, e2eCase{transport: "tcp", mtu: 1400, proxy: true})
			lab.live(t)
			labels := map[string]string{"agent_id": lab.ids["c"], "network_id": e2eNetwork, "edge_id": e2eUUID5(e2eNetwork, "bc"), "transport": "tcp"}
			edge := map[string]string{"agent_id": lab.ids["c"], "network_id": e2eNetwork, "edge_id": e2eUUID5(e2eNetwork, "bc")}
			var before float64
			e2eUntil(t, "c's retransmitted segments in the metrics", 30*time.Second, func() bool {
				var ok bool
				before, ok = lab.metric(t, "graphnet_link_tcp_retransmitted_segments_total", labels)
				return ok
			})

			// b drops every 20th data packet c sends it on the b-c Link's TCP
			// connection. A packet c's own output dropped would not count:
			// the kernel reports that drop to TCP, which sends the data again
			// as new, not as a retransmission.
			lab.inNS(t, "b", "nft", "add", "table", "inet", "lossy")
			t.Cleanup(func() { lab.inNS(t, "b", "nft", "delete", "table", "inet", "lossy") })
			lab.inNS(t, "b", "nft", "add", "chain", "inet", "lossy", "in", "{ type filter hook input priority 0 ; }")
			lab.inNS(t, "b", "nft", "add", "rule", "inet", "lossy", "in", "ip", "saddr", e2eV4["c"], "meta", "l4proto", "tcp", "meta", "length", "gt", "200", "numgen", "inc", "mod", "20", "==", "0", "counter", "drop")

			client, server := lab.session(t, 5320)
			payload := make([]byte, 32<<20)
			sent := make(chan error, 1)
			go func() {
				_, err := server.Write(payload)
				if err == nil {
					err = server.(interface{ CloseWrite() error }).CloseWrite()
				}
				sent <- err
			}()
			received := make(chan int64, 1)
			go func() {
				n, _ := io.Copy(io.Discard, client)
				received <- n
			}()
			var maxLoss float64
			lossSeen := false
			for done := false; !done; {
				select {
				case n := <-received:
					if n != int64(len(payload)) {
						t.Fatalf("a received %d of %d bytes", n, len(payload))
					}
					done = true
				case <-time.After(500 * time.Millisecond):
				}
				if loss, ok := lab.metric(t, "graphnet_edge_active_loss_ratio", edge); ok {
					lossSeen = true
					maxLoss = max(maxLoss, loss)
				}
			}
			if err := <-sent; err != nil {
				t.Fatal(err)
			}
			match := nftPackets.FindStringSubmatch(lab.inNS(t, "b", "nft", "list", "chain", "inet", "lossy", "in"))
			if match == nil {
				t.Fatal("no drop counter")
			}
			dropped, _ := strconv.ParseFloat(match[1], 64)
			if dropped == 0 {
				t.Fatal("nothing was dropped")
			}
			var after float64
			deadline := time.Now().Add(30 * time.Second)
			for {
				after, _ = lab.metric(t, "graphnet_link_tcp_retransmitted_segments_total", labels)
				if after-before >= dropped {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("c's retransmitted segments rose %v -> %v after b dropped %v packets from c; c's TCP connections:\n%s\nnft:\n%s\ntelemetry:\n%s",
						before, after, dropped, lab.inNS(t, "c", "ss", "-tin"), lab.inNS(t, "c", "nft", "list", "ruleset"), lab.debugTelemetry(t, "c"))
				}
				time.Sleep(200 * time.Millisecond)
			}
			cwnd, cwndOK := lab.metric(t, "graphnet_link_tcp_cwnd_segments", labels)
			t.Logf("b dropped %v packets from c; c's retransmitted segments %v -> %v; congestion window %v (%v); active loss ratio at most %v",
				dropped, before, after, cwnd, cwndOK, maxLoss)
			if !lossSeen || maxLoss != 0 {
				t.Errorf("active loss ratio seen %v, at most %v; want 0: the kernel retransmits what TCP loses", lossSeen, maxLoss)
			}
			if !cwndOK || cwnd <= 0 {
				t.Errorf("congestion window %v (%v), want one", cwnd, cwndOK)
			}

			// A shorter failover time renews the Link; the closed Link's
			// counts stay in the totals.
			closed := strings.Count(lab.logLines("c", "link down"), "edge="+e2eUUID5(e2eNetwork, "bc"))
			lab.configure(t, e2eCase{transport: "tcp", mtu: 1400, proxy: true, failover: 2000})
			e2eUntil(t, "c's b-c Link to be renewed", 30*time.Second, func() bool {
				return strings.Count(lab.logLines("c", "link down"), "edge="+e2eUUID5(e2eNetwork, "bc")) > closed
			})
			for range 10 { // the reports of the next 5 s
				time.Sleep(500 * time.Millisecond)
				if now, ok := lab.metric(t, "graphnet_link_tcp_retransmitted_segments_total", labels); !ok || now < after {
					t.Fatalf("c's retransmitted segments %v (%v) after its Link renewed, want at least %v", now, ok, after)
				}
			}
		})
	}
}

// debugTelemetry returns node n's reported Links, for a failure report.
func (l *e2eLab) debugTelemetry(t *testing.T, n string) string {
	var raw []map[string]any
	e2eMust(t, l.api("telemetry", "GET", nil, &raw))
	for _, r := range raw {
		if r["agent_id"] == l.ids[n] {
			return fmt.Sprintf("%v", r["links"])
		}
	}
	return "none"
}

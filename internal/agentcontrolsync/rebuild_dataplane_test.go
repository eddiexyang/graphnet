package agentcontrolsync

import (
	"io"
	"sync"
	"testing"

	"github.com/eddiexyang/graphnet/internal/agent"
	"github.com/eddiexyang/graphnet/internal/testutil"
	"github.com/eddiexyang/graphnet/internal/tunnel"
)

// silentTUN stands in for the operating system's TUN device only: it takes
// writes and has nothing to read until closed.
type silentTUN struct {
	config tunnel.Config
	once   sync.Once
	closed chan struct{}
}

func (d *silentTUN) Read([]byte) (int, error) { <-d.closed; return 0, io.EOF }
func (d *silentTUN) Write(p []byte) (int, error) {
	select {
	case <-d.closed:
		return 0, io.ErrClosedPipe
	default:
		return len(p), nil
	}
}
func (d *silentTUN) Close() error                 { d.once.Do(func() { close(d.closed) }); return nil }
func (d *silentTUN) Name() string                 { return "silent0" }
func (d *silentTUN) Configuration() tunnel.Config { return d.config }
func openSilentTUN(c tunnel.Config) (tunnel.Device, error) {
	return &silentTUN{config: c, closed: make(chan struct{})}, nil
}

// A rebuilt controller restarts revisions. The Agent, restored from the
// configuration its previous process left on disk, applies the new
// controller's lower revision on its real data plane.
func TestRebuiltControllerConfiguresTheDataPlane(t *testing.T) {
	f := newDiskFixture(t)
	f.snapshot.ListenPort = testutil.AgentPort(t)
	f.seed(t, f.rev(500))

	c := f.open(t)
	defer c.Close()
	dp, err := agent.NewDataPlane(t.Context(), f.key, agent.DataPlaneOptions{BindHost: "127.0.0.1", TunnelFactory: openSilentTUN})
	if err != nil {
		t.Fatal(err)
	}
	defer dp.Close()
	r := NewReconciler(c, dp)
	if got, err := r.RestoreFallback(t.Context()); err != nil || got != 500 {
		t.Fatalf("restore = %d, %v", got, err)
	}
	if err := c.SaveRegistration(f.reg); err != nil {
		t.Fatal(err)
	}
	if err := r.Accept(t.Context(), f.rev(3)); err != nil {
		t.Fatal("rebuilt controller's configuration refused:", err)
	}
	if rep := r.Report(""); rep.AppliedRevision != 3 || rep.ConfigError != "" {
		t.Fatalf("report after the rebuilt controller's configuration: %+v", rep)
	}
}


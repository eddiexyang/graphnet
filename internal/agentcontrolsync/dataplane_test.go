package agentcontrolsync

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"testing"

	"github.com/eddiexyang/graphnet/internal/agent"
	"github.com/eddiexyang/graphnet/internal/model"
)

// onDataPlane runs each configuration a test's runtime double receives on a
// real data plane first, and fails where the data plane does, so no test
// passes on behavior only the double has. The double keeps what it records
// and the failures a test injects. The data plane runs embedded, with TUN
// devices that only the operating system's side is missing from.
func onDataPlane(t *testing.T, double Runtime) Runtime {
	t.Helper()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	dp, err := agent.NewDataPlane(context.Background(), key, agent.DataPlaneOptions{Embedded: true, TunnelFactory: openSilentTUN})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { dp.Close() })
	return dataPlaneFirst{Runtime: double, dataPlane: dp}
}

type dataPlaneFirst struct {
	Runtime
	dataPlane *agent.DataPlane
}

func (r dataPlaneFirst) Apply(ctx context.Context, snapshot model.Snapshot) error {
	if err := r.dataPlane.Apply(ctx, snapshot.Clone()); err != nil {
		return fmt.Errorf("data plane: %w", err)
	}
	return r.Runtime.Apply(ctx, snapshot)
}

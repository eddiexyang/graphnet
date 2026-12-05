package ackhandler

import (
	"testing"

	"github.com/eddiexyang/graphnet/internal/quic/bbr"
	"github.com/eddiexyang/graphnet/internal/quic/congestion"
	"github.com/eddiexyang/graphnet/internal/quic/internal/monotime"
	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
	"github.com/eddiexyang/graphnet/internal/quic/internal/utils"
)

// A path migration installs a fresh instance of the configured congestion
// control, not Reno.
func TestMigratedPathKeepsConfiguredCongestionControl(t *testing.T) {
	sph := NewSentPacketHandler(0, 1200, utils.NewRTTStats(), &utils.ConnectionStats{}, true, false, nil, protocol.PerspectiveClient, nil, utils.DefaultLogger)
	var made []congestion.CongestionControl
	sph.SetCongestionControlFactory(func() congestion.CongestionControl {
		cc := bbr.NewBbrSender(bbr.DefaultClock{}, 1200, bbr.ProfileStandard)
		made = append(made, cc)
		return cc
	})
	sph.MigratedPath(monotime.Now(), 1200)
	if len(made) != 2 {
		t.Fatalf("%d congestion controls made, want 2", len(made))
	}
	adapter, ok := sph.(*sentPacketHandler).getCongestionControl().(*ccAdapterEx)
	if !ok || adapter.CC != made[1] {
		t.Fatal("the migrated path does not run the factory's congestion control")
	}
}

package discovery

import (
	"net"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

func TestObservedLeasePublication(t *testing.T) {
	start := time.Unix(1000, 0)
	prior := model.Endpoint{ID: "mapping", URL: "udp://192.0.2.1:24752", Transport: model.UDP, Source: model.Observed, ExpiresAt: start.Add(ObservedLifetime)}
	for _, seconds := range []int{20, 59, 60, 120, 140} {
		now := start.Add(time.Duration(seconds) * time.Second)
		fresh := prior
		fresh.ExpiresAt = now.Add(ObservedLifetime)
		out := CoalesceEndpoints([]model.Endpoint{prior}, []model.Endpoint{fresh}, now)
		want := fresh.ExpiresAt
		if seconds < 60 {
			want = prior.ExpiresAt
		}
		if out[0].ExpiresAt != want {
			t.Fatalf("incorrect lease at %ds", seconds)
		}
	}
	shortened := start.Add(time.Minute)
	if PublishedExpiry(prior.ExpiresAt, shortened, start) != shortened {
		t.Fatal("extended shortened observation")
	}
	if len(CoalesceEndpoints([]model.Endpoint{prior}, nil, start)) != 0 {
		t.Fatal("retained removed endpoint")
	}
}

func TestInterfaceEndpointsSkipsLinkLocal(t *testing.T) {
	ifaces := []net.Interface{
		{Index: 1, Name: "eth0", Flags: net.FlagUp},
		{Index: 2, Name: "eth1", Flags: net.FlagUp},
	}
	physical := map[int]bool{1: true, 2: true}
	_, ll6, _ := net.ParseCIDR("fe80::1/64")
	_, ll4, _ := net.ParseCIDR("169.254.1.2/16")
	_, lan4, _ := net.ParseCIDR("10.0.0.5/24")
	_, pub4, _ := net.ParseCIDR("192.0.2.5/24")
	_, pub6, _ := net.ParseCIDR("2001:db8::5/64")
	eps, err := interfaceEndpoints([]byte("agent"), 24752, ifaces, physical, func(iface net.Interface) ([]net.Addr, error) {
		if iface.Index == 2 {
			return []net.Addr{ll6, ll4, pub4, pub6}, nil
		}
		return []net.Addr{ll6, lan4}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, ep := range eps {
		if err := ep.Validate(); err != nil {
			t.Fatalf("generated invalid endpoint %+v: %v", ep, err)
		}
	}
	// lan4, pub4, pub6 each yield udp+tcp (6 endpoints); ll6 and ll4 are skipped.
	if len(eps) != 6 {
		t.Fatalf("expected 6 valid non-link-local endpoints, got %d: %+v", len(eps), eps)
	}
}

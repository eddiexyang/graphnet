package agent

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"net/netip"
	"slices"
	"time"

	"github.com/eddiexyang/graphnet/internal/discovery"
	"github.com/eddiexyang/graphnet/internal/edge"
	"github.com/eddiexyang/graphnet/internal/model"
)

func (r *DataPlane) discover() {
	defer r.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	var owner *edge.Manager
	var servers []string
	var observed []model.Endpoint
	var lastProbe time.Time
	for {
		select {
		case <-r.ctx.Done():
			return
		case <-ticker.C:
		case <-r.discoveryWake:
		}
		state := r.state.Load()
		if state == nil {
			continue
		}
		endpoints, err := discovery.InterfacesWithOptions(r.identity.Public().(ed25519.PublicKey), state.edges.Port(), discovery.InterfaceOptions{ExcludeContainerIPs: state.snapshot.ExcludeContainerIPs})
		if err != nil {
			r.options.Logger.Warn("interface discovery failed", "error", err)
			continue
		}
		if owner != state.edges || !slices.Equal(servers, state.snapshot.STUNServers) {
			owner, servers = state.edges, slices.Clone(state.snapshot.STUNServers)
			observed, lastProbe = nil, time.Time{}
		}
		probeInterval := 20 * time.Second
		if len(observed) == 0 {
			// Retry promptly at startup if the first STUN round missed or timed out.
			probeInterval = 5 * time.Second
		}
		if len(servers) != 0 && time.Since(lastProbe) >= probeInterval {
			lastProbe = time.Now()
			ctx, cancel := context.WithTimeout(r.ctx, 3500*time.Millisecond)
			binding := state.edges.STUNBinding
			if r.loop != nil {
				binding = func(ctx context.Context, kind model.Transport, server netip.AddrPort) (netip.AddrPort, error) {
					r.loop.stunServer(server.Addr())
					return state.edges.STUNBinding(ctx, kind, server)
				}
			}
			fresh, probeErr := discovery.Observe(ctx, r.identity.Public().(ed25519.PublicKey), servers, binding)
			cancel()
			if probeErr != nil && r.ctx.Err() == nil {
				r.options.Logger.Warn("STUN discovery incomplete", "error", probeErr)
			}
			byID := map[model.ID]model.Endpoint{}
			for _, endpoint := range observed {
				if time.Now().Before(endpoint.ExpiresAt) {
					byID[endpoint.ID] = endpoint
				}
			}
			for _, endpoint := range fresh {
				byID[endpoint.ID] = endpoint
			}
			observed = observed[:0]
			for _, endpoint := range byID {
				observed = append(observed, endpoint)
			}
			slices.SortFunc(observed, func(a, b model.Endpoint) int {
				if n := a.ExpiresAt.Compare(b.ExpiresAt); n != 0 {
					return n
				}
				return cmp.Compare(a.ID, b.ID)
			})
			if len(observed) > model.MaxEndpoints {
				observed = observed[len(observed)-model.MaxEndpoints:]
			}
		}
		combined, found := discovery.SelectEndpoints(state.snapshot.Endpoints, endpoints, observed, time.Now())
		if found > len(combined) {
			r.options.Logger.Warn("discovered endpoint limit reached", "found", found, "available", len(combined))
		}
		// Discard a probe completed for a replaced listener or STUN configuration.
		current := r.state.Load()
		if current == nil || current.edges != state.edges || current.snapshot.ExcludeContainerIPs != state.snapshot.ExcludeContainerIPs || !slices.Equal(current.snapshot.STUNServers, servers) {
			continue
		}
		if r.ctx.Err() != nil {
			return
		}
		err = r.options.Endpoints(combined)
		if err != nil {
			r.options.Logger.Warn("endpoint discovery failed", "error", err)
		}
	}
}

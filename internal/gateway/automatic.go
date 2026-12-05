//go:build !windows

package gateway

import "github.com/eddiexyang/graphnet/internal/model"

// automatic reports whether any entry asks for host forwarding rules.
func automatic(entries []Entry) bool {
	for _, e := range entries {
		if e.Mode != model.GatewayOff {
			return true
		}
	}
	return false
}

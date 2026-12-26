//go:build linux || windows

package tunnel

import "errors"

// NetworkName is the interface name of a network's TUN device: gn and the
// last 13 hex digits of the network's ID, 15 characters, the most an
// interface name holds. It stays across rebuilds and recoveries, so a device
// is opened under it only after the one before it is closed.
func NetworkName(network string) string {
	if len(network) < 13 {
		return "gn" + network
	}
	return "gn" + network[len(network)-13:]
}

// errNoName rejects a device without a name: each network's has its own.
var errNoName = errors.New("TUN interface name required")

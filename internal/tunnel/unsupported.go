//go:build !linux && !darwin && !windows

package tunnel

import (
	"fmt"
	"runtime"
)

func Open(config Config) (Device, error) {
	return nil, fmt.Errorf("native TUN adapter for %s is not implemented yet", runtime.GOOS)
}

// NetworkName names no device where there is no TUN.
func NetworkName(string) string { return "" }

//go:build !linux

package hop

import (
	"math"
	"runtime/debug"
)

// SendBuffer is the most a session end keeps where the kernel's largest
// send buffer is unknown.
func SendBuffer() uint64 { return defaultSendBuffer }

// BudgetLimit is the default hard ceiling for all session ends combined.
func BudgetLimit() uint64 {
	limit := uint64(defaultSendBuffer)
	if memLimit := debug.SetMemoryLimit(-1); memLimit > 0 && memLimit < math.MaxInt64 {
		limit = min(limit, uint64(memLimit))
	}
	return limit
}

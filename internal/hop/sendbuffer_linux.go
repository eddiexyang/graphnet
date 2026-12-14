package hop

import (
	"math"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// SendBuffer, the most a session end keeps, is the kernel's largest TCP send buffer: tcp_wmem's maximum.
func SendBuffer() uint64 {
	raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_wmem")
	if err != nil {
		return defaultSendBuffer
	}
	fields := strings.Fields(string(raw))
	if len(fields) != 3 {
		return defaultSendBuffer
	}
	size, err := strconv.ParseUint(fields[2], 10, 64)
	if err != nil || size == 0 {
		return defaultSendBuffer
	}
	return size
}

// BudgetLimit is the default hard ceiling for all session ends combined on
// Linux: the kernel's tcp_mem low threshold (in pages), bounded by GOMEMLIMIT
// when set.
func BudgetLimit() uint64 {
	limit := uint64(defaultSendBuffer)
	if raw, err := os.ReadFile("/proc/sys/net/ipv4/tcp_mem"); err == nil {
		fields := strings.Fields(string(raw))
		if len(fields) == 3 {
			if pages, err := strconv.ParseUint(fields[0], 10, 64); err == nil && pages > 0 {
				pageSize := uint64(os.Getpagesize())
				if pages <= math.MaxUint64/pageSize {
					limit = pages * pageSize
				}
			}
		}
	}
	if memLimit := debug.SetMemoryLimit(-1); memLimit > 0 && memLimit < math.MaxInt64 {
		limit = min(limit, uint64(memLimit))
	}
	return max(limit, SendBuffer())
}

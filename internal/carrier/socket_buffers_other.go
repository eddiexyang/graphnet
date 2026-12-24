//go:build !linux

package carrier

import "syscall"

// LinkBuffers is Linux's: other platforms keep their own buffering.
func LinkBuffers(_, _ string, _ syscall.RawConn) error { return nil }

//go:build !windows

package testutil

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// reservePort locks a file named after port for the rest of the process, so
// test processes running at once, such as parallel packages, never pick the
// same port. The kernel drops the lock when the process ends.
func reservePort(port uint16) bool {
	file, err := os.OpenFile(filepath.Join(os.TempDir(), fmt.Sprintf("graphnet-test-port-%d.lock", port)), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return false
	}
	if syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		file.Close()
		return false
	}
	reserved = append(reserved, file)
	return true
}

// reserved keeps the locked files open, and so locked.
var reserved []*os.File

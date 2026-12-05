package testutil

// reservePort has no lock to take on Windows: ports are only kept apart
// within a process there.
func reservePort(uint16) bool { return true }

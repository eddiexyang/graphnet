package edge_test

// noHeaders rebuilds no packet header: these tests carry no IP messages.
type noHeaders struct{}

func (noHeaders) Rebuild([]byte, [16]byte, uint8, []byte) bool { return false }

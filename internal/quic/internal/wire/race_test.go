//go:build race

package wire

// raceEnabled: the race detector allocates, so allocation counts mean nothing.
const raceEnabled = true

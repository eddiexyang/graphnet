//go:build !race

package agent

// raceEnabled reports a race detector build; see race_test.go.
const raceEnabled = false

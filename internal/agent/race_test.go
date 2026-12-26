//go:build race

package agent

// raceEnabled reports a race detector build, whose instrumentation costs the
// data path 4 to 10 times its CPU time: throughput tests hold it to floors
// measured in such builds.
const raceEnabled = true

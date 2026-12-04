// Package edge runs this Node's Edges. The Manager listens, dials and accepts
// Links, finds the Edge for a (network, peer) pair and applies snapshots; each
// Edge keeps its Links, deduplicates them, and multiplexes streams over the
// selected one.
package edge

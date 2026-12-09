// Package cluster replicates controller state with Raft. Every member exposes
// the same API; only the elected coordinator orders committed transactions.
package cluster

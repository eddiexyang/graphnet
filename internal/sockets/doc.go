// Package sockets carries per-instance socket hooks through contexts. A host
// application that embeds GraphNet can apply its own socket options and DNS to
// GraphNet's sockets, preventing underlay connections from looping back into a
// host-managed tunnel interface.
//
// Hooks travel in the context because every dial, listen and lookup already
// derives from the context the embedding host starts GraphNet with. Without
// hooks, behavior is unchanged.
package sockets

// Package streamproxy terminates TCP at an access point with gVisor and
// proxies the bytes Node to Node to the egress, over hops that may be
// resumable: a resumable connection survives a Link change by resending
// from what the far end delivered.
package streamproxy

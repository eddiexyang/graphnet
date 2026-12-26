//go:build !linux

package carrier

import "net"

// TCPInfoOf reads TCP_INFO only on Linux.
func TCPInfoOf(net.Conn) (TCPInfo, bool) { return TCPInfo{}, false }

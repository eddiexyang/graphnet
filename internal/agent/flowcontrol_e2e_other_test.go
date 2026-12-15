//go:build !linux

package agent

import "net"

func setTestUDPReadBuffer(uc *net.UDPConn, size int) {
	_ = uc.SetReadBuffer(size)
}

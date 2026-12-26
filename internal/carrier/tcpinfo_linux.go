//go:build linux

package carrier

import (
	"net"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// TCPInfoOf reads TCP_INFO of conn's kernel socket; false when conn is not a
// kernel TCP socket.
func TCPInfoOf(conn net.Conn) (TCPInfo, bool) {
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return TCPInfo{}, false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return TCPInfo{}, false
	}
	var info unix.TCPInfo
	size := uint32(unsafe.Sizeof(info))
	var errno syscall.Errno
	if raw.Control(func(fd uintptr) {
		_, _, errno = unix.Syscall6(unix.SYS_GETSOCKOPT, fd, unix.IPPROTO_TCP, unix.TCP_INFO, uintptr(unsafe.Pointer(&info)), uintptr(unsafe.Pointer(&size)), 0)
	}) != nil || errno != 0 {
		return TCPInfo{}, false
	}
	return tcpInfoFrom(&info, size), true
}

// tcpInfoFrom takes the fields of info the kernel filled: the first size
// bytes.
func tcpInfoFrom(info *unix.TCPInfo, size uint32) TCPInfo {
	var out TCPInfo
	has := func(offset, length uintptr) bool { return offset+length <= uintptr(size) }
	for _, f := range []struct {
		field          TCPField
		offset, length uintptr
		set            func()
	}{
		{TCPSndCwnd, unsafe.Offsetof(info.Snd_cwnd), unsafe.Sizeof(info.Snd_cwnd), func() { out.SndCwnd = info.Snd_cwnd }},
		{TCPRetransSegs, unsafe.Offsetof(info.Total_retrans), unsafe.Sizeof(info.Total_retrans), func() { out.RetransSegs = info.Total_retrans }},
		{TCPDataSegsOut, unsafe.Offsetof(info.Data_segs_out), unsafe.Sizeof(info.Data_segs_out), func() { out.DataSegsOut = info.Data_segs_out }},
		{TCPBytesSent, unsafe.Offsetof(info.Bytes_sent), unsafe.Sizeof(info.Bytes_sent), func() { out.BytesSent = info.Bytes_sent }},
		{TCPRetransBytes, unsafe.Offsetof(info.Bytes_retrans), unsafe.Sizeof(info.Bytes_retrans), func() { out.RetransBytes = info.Bytes_retrans }},
		{TCPDSACKDups, unsafe.Offsetof(info.Dsack_dups), unsafe.Sizeof(info.Dsack_dups), func() { out.DSACKDups = info.Dsack_dups }},
		{TCPRTOs, unsafe.Offsetof(info.Total_rto), unsafe.Sizeof(info.Total_rto), func() { out.RTOs = info.Total_rto }},
		{TCPRTORecoveries, unsafe.Offsetof(info.Total_rto_recoveries), unsafe.Sizeof(info.Total_rto_recoveries), func() { out.RTORecoveries = info.Total_rto_recoveries }},
		{TCPRTOTime, unsafe.Offsetof(info.Total_rto_time), unsafe.Sizeof(info.Total_rto_time), func() { out.RTOTimeMs = info.Total_rto_time }},
	} {
		if has(f.offset, f.length) {
			f.set()
			out.Fields |= f.field
		}
	}
	return out
}

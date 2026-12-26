//go:build linux

package carrier

import (
	"net"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

// Only the fields within the length the kernel returned count: an older
// kernel's shorter struct leaves the rest out rather than reporting them 0.
func TestTCPInfoTakesTheFieldsTheKernelFilled(t *testing.T) {
	info := unix.TCPInfo{Snd_cwnd: 10, Total_retrans: 3, Data_segs_out: 9, Bytes_sent: 900, Bytes_retrans: 300, Dsack_dups: 1, Total_rto: 2, Total_rto_recoveries: 1, Total_rto_time: 250}
	all := TCPSndCwnd | TCPRetransSegs | TCPDataSegsOut | TCPBytesSent | TCPRetransBytes | TCPDSACKDups | TCPRTOs | TCPRTORecoveries | TCPRTOTime
	rto := TCPRTOs | TCPRTORecoveries | TCPRTOTime
	for _, tc := range []struct {
		name   string
		size   uintptr
		fields TCPField
	}{
		{"Linux 6.7 and later", unsafe.Sizeof(info), all},
		{"before tcpi_total_rto, Linux 6.6", unsafe.Offsetof(info.Total_rto), all &^ rto},
		{"before tcpi_bytes_sent, Linux 4.18", unsafe.Offsetof(info.Bytes_sent), TCPSndCwnd | TCPRetransSegs | TCPDataSegsOut},
		{"up to tcpi_snd_cwnd", unsafe.Offsetof(info.Snd_cwnd) + unsafe.Sizeof(info.Snd_cwnd), TCPSndCwnd},
	} {
		got := tcpInfoFrom(&info, uint32(tc.size))
		if got.Fields != tc.fields {
			t.Errorf("%s: fields %b, want %b", tc.name, got.Fields, tc.fields)
		}
		if got.Fields&TCPRTOs == 0 && (got.RTOs != 0 || got.RTOTimeMs != 0) {
			t.Errorf("%s: took fields past the kernel's length: %+v", tc.name, got)
		}
	}
}

// A kernel TCP socket reports its counts; on Linux 6.7 and later, every field.
func TestTCPInfoOfASocket(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	info, ok := TCPInfoOf(conn)
	if !ok || info.Fields&TCPRetransSegs == 0 || info.Fields&TCPSndCwnd == 0 || info.SndCwnd == 0 {
		t.Fatalf("TCP_INFO of a socket: %+v %v", info, ok)
	}
	if _, ok := TCPInfoOf(&net.UnixConn{}); ok {
		t.Fatal("a Unix socket reported TCP_INFO")
	}
}

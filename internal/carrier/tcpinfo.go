package carrier

// TCPInfo is what the kernel reports of a TCP connection (TCP_INFO): its
// counts so far and its congestion window now. A lost segment on a
// TCP-carried Link never reaches the Link's own probes: the kernel
// retransmits it, and these count that. Fields says which ones the kernel
// filled; an older kernel returns a shorter struct, and the rest are 0 but
// not counts.
type TCPInfo struct {
	Fields TCPField
	// RetransSegs and RetransBytes are the segments and bytes retransmitted
	// (tcpi_total_retrans, tcpi_bytes_retrans).
	RetransSegs  uint32
	RetransBytes uint64
	// DSACKDups is the retransmitted segments the peer reported it already
	// had (tcpi_dsack_dups).
	DSACKDups uint32
	// RTOs, RTORecoveries and RTOTimeMs are the retransmission timeouts, the
	// recoveries they started and the milliseconds spent in those
	// (tcpi_total_rto, tcpi_total_rto_recoveries, tcpi_total_rto_time).
	RTOs, RTORecoveries uint16
	RTOTimeMs           uint32
	// DataSegsOut and BytesSent are the data segments and bytes sent,
	// retransmissions included (tcpi_data_segs_out, tcpi_bytes_sent).
	DataSegsOut uint32
	BytesSent   uint64
	// SndCwnd is the congestion window in segments now (tcpi_snd_cwnd).
	SndCwnd uint32
}

// TCPField is one of TCPInfo's fields.
type TCPField uint16

const (
	TCPSndCwnd TCPField = 1 << iota
	TCPRetransSegs
	TCPRetransBytes
	TCPDSACKDups
	TCPRTOs
	TCPRTORecoveries
	TCPRTOTime
	TCPDataSegsOut
	TCPBytesSent
)

// TCPInfoReporter is a connection that reports its kernel TCP connection's
// TCP_INFO, when it has one.
type TCPInfoReporter interface{ TCPInfo() (TCPInfo, bool) }

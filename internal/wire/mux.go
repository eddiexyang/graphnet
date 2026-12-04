package wire

// Mux frames ride in MsgStream Link messages:
//
//	data        [MsgStream][MuxData][stream ID 8][offset 8][flags][bytes]
//	ack         [MsgStream][MuxAck][stream ID 8][received 8][limit 8]
//	            + [delivered 8] on a resumable connection's hop
//	window ack  [MsgStream][MuxWindowAck][stream ID 8][received 8][limit 8][consumed 8]
//	            + [delivered 8] on a resumable connection's hop
//	reset       [MsgStream][MuxReset][stream ID 8], + [1] when it also resets
//	            the resumable connection
const (
	MuxData      = 1
	MuxAck       = 2
	MuxReset     = 3
	MuxWindowAck = 4
)

// Data frame flags.
const (
	MuxFin = 1
	// MuxEnd, with MuxFin on a resumable connection's hop: that direction of
	// the connection ended.
	MuxEnd = 2
	// MuxWindowed marks every data frame of a stream whose windows follow the
	// kernel's receive buffer; both ends acknowledge it with MuxWindowAck.
	MuxWindowed = 4
)

const (
	// MuxHeader is the Link kind, frame type and stream ID.
	MuxHeader     = 1 + 1 + 8
	MuxDataHeader = MuxHeader + 8 + 1
	MuxMaxData    = MaxPlaintext - MuxDataHeader
	MuxAckSize    = MuxHeader + 8 + 8
	// MuxSessionAckSize adds the far end's delivered offset.
	MuxSessionAckSize       = MuxAckSize + 8
	MuxWindowAckSize        = MuxAckSize + 8
	MuxWindowSessionAckSize = MuxWindowAckSize + 8
	MuxResetSize            = MuxHeader + 1
)

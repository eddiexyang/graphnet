package wire

// Link message kinds: the first plaintext byte of every Link message.
//
// Capability hellos are [kind][1]. A Link closes on a kind it does not
// expect, so stream, link-state, resume, window, size-probe and QUIC
// substream messages are sent only after the peer's hello.
const (
	// MsgData is [kind][overlay frame].
	MsgData = 1
	// MsgPing is [kind][nonce 8][last pong nonce received 8].
	MsgPing = 2
	// MsgPong is [kind][nonce 8].
	MsgPong = 3
	// Selection messages are [kind][term 16][sequence 8].
	MsgPrepare = 4
	MsgAccept  = 5
	MsgCommit  = 6
	MsgConfirm = 7
	// MsgPath is [kind][ack 0|1][observed remote address, text].
	MsgPath = 8
	// Retirement messages are [kind][Link ID 32].
	MsgRetire  = 9
	MsgRetired = 10

	MsgStreamHello = 11
	// MsgStream is [kind][mux frame]; see mux.go.
	MsgStream         = 12
	MsgLinkStateHello = 13
	// MsgLinkState is [kind][advertisement].
	MsgLinkState = 14
	// MsgIP is [kind][hop limit][IP packet]. The receiver rebuilds the
	// overlay header from its forwarding table.
	MsgIP = 16

	MsgSizeProbeHello = 17
	// MsgSizeProbe is [kind][nonce 8][padding]; MsgSizeProbeReply answers it
	// with [kind][nonce 8].
	MsgSizeProbe       = 18
	MsgSizeProbeReply  = 19
	MsgResumeHello     = 20
	MsgWindowHello     = 24
	MsgQUICStreamHello = 25
	// MsgHopDelivered is [kind][flags][stream ID 8][consumed 8][delivered 8],
	// sent on QUIC stream 0 for a hop stream.
	MsgHopDelivered = 26
)

// Fixed Link message sizes, kind byte included.
const (
	PingSize         = 17
	PongSize         = 9
	SelectionSize    = 25
	RetireSize       = 33
	HelloSize        = 2
	HopDeliveredSize = 26
	// MaxPathSize bounds a path message's observed address.
	MaxPathSize = 130
)

// MsgHopDelivered flags.
const (
	HopFlagFin      = 1 << 0
	HopFlagExplicit = 1 << 1
)

// QUIC substream record kinds. The packet substream uses 1..2; hop streams
// use 10..11.
const (
	RecordPackets     = 1
	RecordPacketFrame = 2
	RecordHopData     = 10
	RecordHopFin      = 11
)

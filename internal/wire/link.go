package wire

import "encoding/binary"

// Link message kinds: the first plaintext byte of every Link message. A
// Link closes on a kind it does not expect.
const (
	// MsgHello is the initiator's first message; see Hello.
	MsgHello = 0x00
	// MsgData is [kind][overlay frame].
	MsgData = 0x01
	// MsgPing is [kind][nonce 8][last pong nonce received 8].
	MsgPing = 0x02
	// MsgPong is [kind][nonce 8].
	MsgPong = 0x03
	// Selection messages are [kind][term 16][sequence 8].
	MsgPrepare = 0x04
	MsgAccept  = 0x05
	MsgCommit  = 0x06
	MsgConfirm = 0x07
	// MsgPath is [kind][ack 0|1][observed remote address, text].
	MsgPath = 0x08
	// Retirement messages are [kind][Link ID 32].
	MsgRetire  = 0x09
	MsgRetired = 0x0A
	// MsgHelloAck is the responder's first message:
	// [kind][version][confirmed capabilities 2].
	MsgHelloAck = 0x0B
	// MsgStream is [kind][mux frame]; see mux.go.
	MsgStream = 0x0C
	// MsgLinkState is [kind][advertisement].
	MsgLinkState = 0x0E
	// MsgIP is [kind][hop limit][IP packet]. The receiver rebuilds the
	// overlay header from its forwarding table.
	MsgIP = 0x10
	// MsgSizeProbe is [kind][nonce 8][padding]; MsgSizeProbeReply answers it
	// with the same bytes.
	MsgSizeProbe      = 0x12
	MsgSizeProbeReply = 0x13
	// MsgHopDelivered is [kind][flags][stream ID 8][consumed 8][delivered 8],
	// sent on QUIC stream 0 for a hop stream.
	MsgHopDelivered = 0x1A
	// MsgCredit is [kind][limit 8]: the peer may send sealed bytes up to limit.
	MsgCredit = 0x1B
	// MsgClose is [kind][reason].
	MsgClose = 0x1C
)

// Fixed Link message sizes, kind byte included.
const (
	PingSize         = 17
	PongSize         = 9
	SelectionSize    = 25
	RetireSize       = 33
	HopDeliveredSize = 26
	HelloAckSize     = 4
	CreditSize       = 9
	CloseSize        = 2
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

// Before HELLO_ACK, neither side sends another message. CREDIT and CLOSE
// exist only on a TCP connection that several Links share.
const (
	helloVersion = 0x03
	helloFixed   = 89
)

// Capabilities a HELLO offers and a HELLO_ACK confirms.
const (
	CapPathExchange = 1 << iota
	CapStreams
	CapQUICStreams
	CapLinkState
	CapSizeProbe
	CapResume
	CapWindows
)

// Close reasons.
const (
	CloseNormal   = 0
	CloseProtocol = 1
	CloseRetired  = 2
	CloseCredit   = 3
)

// Hello is the initiator's first Link message: what it dialed and offers.
type Hello struct {
	Network, Edge, Candidate [16]byte
	// Endpoint fingerprints the responder endpoint the initiator dialed;
	// Scope, when non-zero, the initiator endpoint that scopes a link-local
	// address.
	Endpoint, Scope [16]byte
	Caps            uint16
	HeartbeatMS     uint32
	// Target is the address dialed, 0, 4 or 16 bytes.
	Target []byte
}

// AppendHello appends [0x00][ver][network][edge][candidate][endpoint][scope]
// [caps 2][heartbeat 4][family][target].
func AppendHello(dst []byte, h Hello) []byte {
	dst = append(dst, MsgHello, helloVersion)
	for _, id := range [][16]byte{h.Network, h.Edge, h.Candidate, h.Endpoint, h.Scope} {
		dst = append(dst, id[:]...)
	}
	dst = binary.BigEndian.AppendUint16(dst, h.Caps)
	dst = binary.BigEndian.AppendUint32(dst, h.HeartbeatMS)
	switch len(h.Target) {
	case 4:
		dst = append(dst, 4)
	case 16:
		dst = append(dst, 6)
	default:
		return append(dst, 0)
	}
	return append(dst, h.Target...)
}

func ParseHello(raw []byte) (Hello, error) {
	var h Hello
	if len(raw) < helloFixed || raw[0] != MsgHello || raw[1] != helloVersion {
		return h, errFrame
	}
	ids := []*[16]byte{&h.Network, &h.Edge, &h.Candidate, &h.Endpoint, &h.Scope}
	for i, id := range ids {
		*id = [16]byte(raw[2+16*i : 18+16*i])
	}
	h.Caps = binary.BigEndian.Uint16(raw[82:84])
	h.HeartbeatMS = binary.BigEndian.Uint32(raw[84:88])
	want := map[byte]int{0: 0, 4: 4, 6: 16}
	size, ok := want[raw[88]]
	if !ok || len(raw) != helloFixed+size || h.Network == [16]byte{} || h.Edge == [16]byte{} || h.Candidate == [16]byte{} {
		return Hello{}, errFrame
	}
	if size > 0 {
		h.Target = append([]byte(nil), raw[helloFixed:]...)
	}
	return h, nil
}

// AppendHelloAck appends [0x0B][ver][confirmed caps 2].
func AppendHelloAck(dst []byte, caps uint16) []byte {
	return binary.BigEndian.AppendUint16(append(dst, MsgHelloAck, helloVersion), caps)
}

func ParseHelloAck(raw []byte) (uint16, error) {
	if len(raw) != HelloAckSize || raw[0] != MsgHelloAck || raw[1] != helloVersion {
		return 0, errFrame
	}
	return binary.BigEndian.Uint16(raw[2:]), nil
}

// AppendCredit appends [0x1B][limit 8]: the peer may send body bytes on this
// index up to limit.
func AppendCredit(dst []byte, limit uint64) []byte {
	return binary.BigEndian.AppendUint64(append(dst, MsgCredit), limit)
}

func ParseCredit(raw []byte) (uint64, error) {
	if len(raw) != CreditSize || raw[0] != MsgCredit {
		return 0, errFrame
	}
	return binary.BigEndian.Uint64(raw[1:]), nil
}

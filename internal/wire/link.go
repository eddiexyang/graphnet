package wire

import "encoding/binary"

// Link message kinds: the first plaintext byte of every Link message. A
// Link closes on a known kind it does not expect. It ignores a kind it does
// not know, a mux frame kind it does not know, and bytes after the fields of
// a fixed-size message or HELLO, so a later version may add them (see
// LinkFeatures).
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
	// MsgHelloAck is the responder's first message: [kind][version].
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
	// MsgCredit is [kind][limit 8]: the peer may send sealed bytes up to limit.
	MsgCredit = 0x1B
	// MsgClose is [kind][reason].
	MsgClose = 0x1C
)

// LinkFeatures are what this version's Link receiver takes from a later
// version. Agents state them to the controller, which gives each Agent its
// peers'; a sender uses an addition only toward a peer whose features have it.
// Agents up to v0.2.13 state none, and close a Link on any addition.
const LinkFeatures = FeatureTolerant

// FeatureTolerant: the receiver ignores Link message kinds and mux frame kinds
// it does not know, and bytes after the fields of a fixed-size message or
// HELLO.
const FeatureTolerant uint64 = 1 << 0

// Fixed Link message sizes, kind byte included.
const (
	PingSize      = 17
	PongSize      = 9
	SelectionSize = 25
	RetireSize    = 33
	HelloAckSize  = 2
	CreditSize    = 9
	CloseSize     = 2
	// MaxPathSize bounds a path message's observed address.
	MaxPathSize = 130
)

// Before HELLO_ACK, neither side sends another message. CREDIT and CLOSE
// exist only on a TCP connection that several Links share.
const (
	helloVersion = 0x03
	helloFixed   = 87
)

// Close reasons.
const (
	CloseNormal   = 0
	CloseProtocol = 1
	CloseRetired  = 2
	CloseCredit   = 3
)

// Hello is the initiator's first Link message: what it dialed.
type Hello struct {
	Network, Edge, Candidate [16]byte
	// Endpoint fingerprints the responder endpoint the initiator dialed;
	// Scope, when non-zero, the initiator endpoint that scopes a link-local
	// address.
	Endpoint, Scope [16]byte
	HeartbeatMS     uint32
	// Target is the address dialed, 0, 4 or 16 bytes.
	Target []byte
}

// AppendHello appends [0x00][ver][network][edge][candidate][endpoint][scope]
// [heartbeat 4][family][target].
func AppendHello(dst []byte, h Hello) []byte {
	dst = append(dst, MsgHello, helloVersion)
	for _, id := range [][16]byte{h.Network, h.Edge, h.Candidate, h.Endpoint, h.Scope} {
		dst = append(dst, id[:]...)
	}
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
	h.HeartbeatMS = binary.BigEndian.Uint32(raw[82:86])
	want := map[byte]int{0: 0, 4: 4, 6: 16}
	size, ok := want[raw[86]]
	if !ok || len(raw) < helloFixed+size || h.Network == [16]byte{} || h.Edge == [16]byte{} || h.Candidate == [16]byte{} {
		return Hello{}, errFrame
	}
	if size > 0 {
		h.Target = append([]byte(nil), raw[helloFixed:helloFixed+size]...)
	}
	return h, nil
}

// AppendHelloAck appends [0x0B][ver].
func AppendHelloAck(dst []byte) []byte {
	return append(dst, MsgHelloAck, helloVersion)
}

func ParseHelloAck(raw []byte) error {
	if len(raw) < HelloAckSize || raw[0] != MsgHelloAck || raw[1] != helloVersion {
		return errFrame
	}
	return nil
}

// AppendCredit appends [0x1B][limit 8]: the peer may send body bytes on this
// index up to limit.
func AppendCredit(dst []byte, limit uint64) []byte {
	return binary.BigEndian.AppendUint64(append(dst, MsgCredit), limit)
}

// AppendClose appends [0x1C][reason].
func AppendClose(dst []byte, reason byte) []byte {
	return append(dst, MsgClose, reason)
}

func ParseClose(raw []byte) (byte, error) {
	if len(raw) < CloseSize || raw[0] != MsgClose {
		return 0, errFrame
	}
	return raw[1], nil
}

func ParseCredit(raw []byte) (uint64, error) {
	if len(raw) < CreditSize || raw[0] != MsgCredit {
		return 0, errFrame
	}
	return binary.BigEndian.Uint64(raw[1:]), nil
}

// CompactIP reserves the high half of the Link kind space for IP hops 1..127.
const CompactIP byte = 0x80

func CanCompactIP(p []byte) bool {
	return len(p) > 2 && p[0] == MsgIP && p[1] > 0 && p[1] < CompactIP
}

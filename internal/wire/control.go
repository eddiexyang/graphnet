package wire

import (
	"encoding/binary"
	"errors"
)

// The Link messages other than HELLO, HELLO_ACK, CREDIT and CLOSE (see
// link.go). Each Append writes one whole message, its kind first, after dst;
// each Parse reads one and rejects any other length or kind.
//
//	PING            [MsgPing][nonce 8][last pong nonce 8]
//	PONG            [MsgPong][nonce 8]
//	selection       [MsgPrepare|MsgAccept|MsgCommit|MsgConfirm][term 16][sequence 8]
//	PATH            [MsgPath][ack 0|1][observed address]
//	RETIRE(D)       [MsgRetire|MsgRetired][Link ID 32]
//	SIZEPROBE       [MsgSizeProbe|MsgSizeProbeReply][nonce 8][zeros], SizeProbeSize bytes
//	HOP_DELIVERED   [MsgHopDelivered][flags][stream ID 8][consumed 8][delivered 8]
//	IP              [MsgIP][hop limit][IP packet]
//	DATA            [MsgData][overlay frame]
//	LINKSTATE       [MsgLinkState][advertisement]

// SizeProbeSize spans more than one full TCP segment on common paths.
const SizeProbeSize = 2048

var errMessage = errors.New("malformed Link message")

func AppendPing(dst []byte, nonce, lastPong uint64) []byte {
	dst = append(dst, MsgPing)
	dst = binary.BigEndian.AppendUint64(dst, nonce)
	return binary.BigEndian.AppendUint64(dst, lastPong)
}

func ParsePing(raw []byte) (nonce, lastPong uint64, err error) {
	if len(raw) != PingSize || raw[0] != MsgPing {
		return 0, 0, errMessage
	}
	return binary.BigEndian.Uint64(raw[1:9]), binary.BigEndian.Uint64(raw[9:]), nil
}

func AppendPong(dst []byte, nonce uint64) []byte {
	return binary.BigEndian.AppendUint64(append(dst, MsgPong), nonce)
}

func ParsePong(raw []byte) (uint64, error) {
	if len(raw) != PongSize || raw[0] != MsgPong {
		return 0, errMessage
	}
	return binary.BigEndian.Uint64(raw[1:]), nil
}

// Selection is a coordinated-selection message of an Edge.
type Selection struct {
	Kind     byte // MsgPrepare, MsgAccept, MsgCommit or MsgConfirm
	Term     [16]byte
	Sequence uint64
}

func AppendSelection(dst []byte, s Selection) []byte {
	dst = append(append(dst, s.Kind), s.Term[:]...)
	return binary.BigEndian.AppendUint64(dst, s.Sequence)
}

// ParseSelection also rejects a zero term or sequence, which no Edge sends.
func ParseSelection(raw []byte) (Selection, error) {
	if len(raw) != SelectionSize || raw[0] < MsgPrepare || raw[0] > MsgConfirm {
		return Selection{}, errMessage
	}
	s := Selection{Kind: raw[0], Term: [16]byte(raw[1:17]), Sequence: binary.BigEndian.Uint64(raw[17:])}
	if s.Sequence == 0 || s.Term == [16]byte{} {
		return Selection{}, errMessage
	}
	return s, nil
}

// AppendPath states the address the peer's packets arrive from; ack says the
// peer's own PATH arrived.
func AppendPath(dst []byte, ack bool, observed string) []byte {
	flag := byte(0)
	if ack {
		flag = 1
	}
	return append(append(dst, MsgPath, flag), observed...)
}

func ParsePath(raw []byte) (ack bool, observed string, err error) {
	if len(raw) < 3 || len(raw) > MaxPathSize || raw[0] != MsgPath || raw[1] > 1 {
		return false, "", errMessage
	}
	return raw[1] == 1, string(raw[2:]), nil
}

// AppendRetire asks the peer to retire Link id, or acknowledges that it did.
func AppendRetire(dst []byte, id [32]byte, ack bool) []byte {
	kind := byte(MsgRetire)
	if ack {
		kind = MsgRetired
	}
	return append(append(dst, kind), id[:]...)
}

func ParseRetire(raw []byte) (id [32]byte, ack bool, err error) {
	if len(raw) != RetireSize || raw[0] != MsgRetire && raw[0] != MsgRetired {
		return id, false, errMessage
	}
	return [32]byte(raw[1:]), raw[0] == MsgRetired, nil
}

// AppendSizeProbe writes a probe, or its reply, of SizeProbeSize bytes.
func AppendSizeProbe(dst []byte, nonce uint64, reply bool) []byte {
	kind := byte(MsgSizeProbe)
	if reply {
		kind = MsgSizeProbeReply
	}
	dst = binary.BigEndian.AppendUint64(append(dst, kind), nonce)
	return append(dst, make([]byte, SizeProbeSize-9)...)
}

func ParseSizeProbe(raw []byte) (nonce uint64, reply bool, err error) {
	if len(raw) != SizeProbeSize || raw[0] != MsgSizeProbe && raw[0] != MsgSizeProbeReply {
		return 0, false, errMessage
	}
	return binary.BigEndian.Uint64(raw[1:9]), raw[0] == MsgSizeProbeReply, nil
}

// HopDelivered reports what a QUIC hop stream's far end consumed and, on a
// relay, delivered.
type HopDelivered struct {
	Stream, Consumed, Delivered uint64
	// FinConsumed: the reader took the stream's FIN. Explicit: Delivered is
	// a relay's report, not implied by Consumed.
	FinConsumed, Explicit bool
}

func AppendHopDelivered(dst []byte, h HopDelivered) []byte {
	var flags byte
	if h.FinConsumed {
		flags |= HopFlagFin
	}
	if h.Explicit {
		flags |= HopFlagExplicit
	}
	dst = append(dst, MsgHopDelivered, flags)
	dst = binary.BigEndian.AppendUint64(dst, h.Stream)
	dst = binary.BigEndian.AppendUint64(dst, h.Consumed)
	return binary.BigEndian.AppendUint64(dst, h.Delivered)
}

func ParseHopDelivered(raw []byte) (HopDelivered, error) {
	if len(raw) != HopDeliveredSize || raw[0] != MsgHopDelivered {
		return HopDelivered{}, errMessage
	}
	return HopDelivered{
		Stream:      binary.BigEndian.Uint64(raw[2:10]),
		Consumed:    binary.BigEndian.Uint64(raw[10:18]),
		Delivered:   binary.BigEndian.Uint64(raw[18:26]),
		FinConsumed: raw[1]&HopFlagFin != 0,
		Explicit:    raw[1]&HopFlagExplicit != 0,
	}, nil
}

// AppendIP writes an IP message; the receiver rebuilds the overlay header.
func AppendIP(dst []byte, hopLimit byte, packet []byte) []byte {
	return append(append(dst, MsgIP, hopLimit), packet...)
}

// AppendData writes a DATA message: an overlay frame that is not an IP
// packet.
func AppendData(dst, frame []byte) []byte {
	return append(append(dst, MsgData), frame...)
}

// AppendLinkState writes a LINKSTATE message carrying an advertisement.
func AppendLinkState(dst, advertisement []byte) []byte {
	return append(append(dst, MsgLinkState), advertisement...)
}

// AppendMuxHeader writes a mux frame's Link kind, frame type and stream ID.
func AppendMuxHeader(dst []byte, kind byte, stream uint64) []byte {
	return binary.BigEndian.AppendUint64(append(dst, MsgStream, kind), stream)
}

// AppendMuxData writes a data frame's header; its bytes follow.
func AppendMuxData(dst []byte, stream, offset uint64, flags byte) []byte {
	dst = binary.BigEndian.AppendUint64(AppendMuxHeader(dst, MuxData, stream), offset)
	return append(dst, flags)
}

// MuxAckFields are an acknowledgement's offsets; Delivered is sent on a
// resumable connection's relay hop only.
type MuxAckFields struct {
	Received, Limit, Consumed, Delivered uint64
	Relay                                bool
}

func AppendMuxAck(dst []byte, stream uint64, a MuxAckFields) []byte {
	dst = AppendMuxHeader(dst, MuxAck, stream)
	dst = binary.BigEndian.AppendUint64(dst, a.Received)
	dst = binary.BigEndian.AppendUint64(dst, a.Limit)
	dst = binary.BigEndian.AppendUint64(dst, a.Consumed)
	if a.Relay {
		dst = binary.BigEndian.AppendUint64(dst, a.Delivered)
	}
	return dst
}

// AppendMuxReset resets a stream; abort also resets its resumable
// connection.
func AppendMuxReset(dst []byte, stream uint64, abort bool) []byte {
	dst = AppendMuxHeader(dst, MuxReset, stream)
	if abort {
		dst = append(dst, 1)
	}
	return dst
}

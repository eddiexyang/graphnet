package wire

import (
	"bytes"
	"testing"
)

// Every Link message parses back to what was appended, and a message one
// byte short or long, or of another kind, does not parse.
func TestControlMessagesRoundTrip(t *testing.T) {
	mutations := func(t *testing.T, raw []byte, parse func([]byte) error) {
		t.Helper()
		if err := parse(raw); err != nil {
			t.Fatalf("%x: %v", raw, err)
		}
		for _, bad := range [][]byte{raw[:len(raw)-1], append(bytes.Clone(raw), 0), append([]byte{0xff}, raw[1:]...)} {
			if parse(bad) == nil {
				t.Fatalf("%x parsed", bad)
			}
		}
	}
	nonce, last, err := ParsePing(AppendPing(nil, 7, 6))
	if err != nil || nonce != 7 || last != 6 {
		t.Fatal("ping", nonce, last, err)
	}
	mutations(t, AppendPing(nil, 7, 6), func(b []byte) error { _, _, err := ParsePing(b); return err })
	if n, err := ParsePong(AppendPong(nil, 7)); err != nil || n != 7 {
		t.Fatal("pong", n, err)
	}
	mutations(t, AppendPong(nil, 7), func(b []byte) error { _, err := ParsePong(b); return err })

	for _, kind := range []byte{MsgPrepare, MsgAccept, MsgCommit, MsgConfirm} {
		want := Selection{Kind: kind, Term: [16]byte{1}, Sequence: 3}
		if got, err := ParseSelection(AppendSelection(nil, want)); err != nil || got != want {
			t.Fatal("selection", got, err)
		}
		mutations(t, AppendSelection(nil, want), func(b []byte) error { _, err := ParseSelection(b); return err })
	}
	if _, err := ParseSelection(AppendSelection(nil, Selection{Kind: MsgPrepare, Sequence: 3})); err == nil {
		t.Fatal("a zero term parsed")
	}
	if _, err := ParseSelection(AppendSelection(nil, Selection{Kind: MsgPrepare, Term: [16]byte{1}})); err == nil {
		t.Fatal("a zero sequence parsed")
	}

	for _, ack := range []bool{false, true} {
		got, observed, err := ParsePath(AppendPath(nil, ack, "192.0.2.1:9"))
		if err != nil || got != ack || observed != "192.0.2.1:9" {
			t.Fatal("path", got, observed, err)
		}
		id := [32]byte{9, 31: 1}
		gotID, gotAck, err := ParseRetire(AppendRetire(nil, id, ack))
		if err != nil || gotID != id || gotAck != ack {
			t.Fatal("retire", gotID, gotAck, err)
		}
		mutations(t, AppendRetire(nil, id, ack), func(b []byte) error { _, _, err := ParseRetire(b); return err })
		n, reply, err := ParseSizeProbe(AppendSizeProbe(nil, 5, ack))
		if err != nil || n != 5 || reply != ack {
			t.Fatal("size probe", n, reply, err)
		}
		mutations(t, AppendSizeProbe(nil, 5, ack), func(b []byte) error { _, _, err := ParseSizeProbe(b); return err })
	}
	if _, _, err := ParsePath(append([]byte{MsgPath, 2}, "192.0.2.1:9"...)); err == nil {
		t.Fatal("a path ack of 2 parsed")
	}
	if _, _, err := ParsePath(AppendPath(nil, false, string(make([]byte, MaxPathSize)))); err == nil {
		t.Fatal("an oversized path parsed")
	}

	for _, want := range []HopDelivered{{Stream: 1, Consumed: 2, Delivered: 3}, {Stream: 4, Consumed: 5, Delivered: 5, FinConsumed: true, Explicit: true}} {
		got, err := ParseHopDelivered(AppendHopDelivered(nil, want))
		if err != nil || got != want {
			t.Fatal("hop delivered", got, err)
		}
		mutations(t, AppendHopDelivered(nil, want), func(b []byte) error { _, err := ParseHopDelivered(b); return err })
	}

	if got := AppendMuxAck(nil, 1, MuxAckFields{Relay: true}); len(got) != MuxSessionAckSize {
		t.Fatal("session ack size", len(got))
	}
	if got := AppendMuxAck(nil, 1, MuxAckFields{Delivered: 7}); len(got) != MuxAckSize {
		t.Fatal("ack size", len(got))
	}
	if got := AppendMuxData(nil, 1, 2, MuxFin); len(got) != MuxDataHeader {
		t.Fatal("data header size", len(got))
	}
	if a, b := AppendMuxReset(nil, 1, false), AppendMuxReset(nil, 1, true); len(a) != MuxHeader || len(b) != MuxResetSize {
		t.Fatal("reset sizes", len(a), len(b))
	}
}

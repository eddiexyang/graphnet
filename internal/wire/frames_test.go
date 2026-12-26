package wire

import (
	"bytes"
	"testing"
)

func TestHelloLayout(t *testing.T) {
	h := Hello{Network: [16]byte{1}, Edge: [16]byte{2}, Candidate: [16]byte{3}, Endpoint: [16]byte{4}, HeartbeatMS: 1000}
	for _, target := range [][]byte{nil, {10, 0, 0, 1}, bytes.Repeat([]byte{0xfe}, 16)} {
		h.Target = target
		raw := AppendHello(nil, h)
		if len(raw) != 87+len(target) {
			t.Fatalf("hello of %d bytes for a %d-byte target", len(raw), len(target))
		}
		got, err := ParseHello(raw)
		if err != nil || got.HeartbeatMS != 1000 || got.Candidate != h.Candidate || !bytes.Equal(got.Target, target) {
			t.Fatalf("roundtrip %+v %v", got, err)
		}
	}
	if _, err := ParseHello(AppendHello(nil, h)[:88]); err == nil {
		t.Fatal("accepted a truncated target")
	}
	// Bytes after the target are a later version's fields.
	h.Target = []byte{10, 0, 0, 1}
	if got, err := ParseHello(append(AppendHello(nil, h), 0xaa, 0xbb)); err != nil || !bytes.Equal(got.Target, h.Target) || got.HeartbeatMS != 1000 {
		t.Fatalf("hello with later fields: %+v %v", got, err)
	}
	if err := ParseHelloAck(AppendHelloAck(nil)); err != nil {
		t.Fatal(err)
	}
	if err := ParseHelloAck(append(AppendHelloAck(nil), 0xaa)); err != nil {
		t.Fatal("hello ack with a later field:", err)
	}
	limit, err := ParseCredit(AppendCredit(nil, 256<<10))
	if err != nil || limit != 256<<10 {
		t.Fatal(limit, err)
	}
	if limit, err := ParseCredit(append(AppendCredit(nil, 256<<10), 0xaa)); err != nil || limit != 256<<10 {
		t.Fatal("credit with a later field:", limit, err)
	}
	if reason, err := ParseClose(append(AppendClose(nil, CloseCredit), 0xaa)); err != nil || reason != CloseCredit {
		t.Fatal("close with a later field:", reason, err)
	}
}

func TestStreamIndexRules(t *testing.T) {
	for _, tc := range []struct {
		index uint32
		lower bool
		ok    bool
	}{
		{0, false, false},
		{1, false, true},
		{1, true, false},
		{IndexHighBit | 1, true, true},
		{0x47455420, false, false},
	} {
		if ValidStreamIndex(tc.index, tc.lower) != tc.ok {
			t.Errorf("index %#x lower %v", tc.index, tc.lower)
		}
	}
	if !IsHTTP([]byte("GET /")) {
		t.Fatal("GET not recognized")
	}
}

func TestUDPFrames(t *testing.T) {
	data := make([]byte, UDPDataHeaderSize+TagSize+1)
	PutUDPDataHeader(data, 7, 9)
	if r, ok := UDPReceiver(data); !ok || r != 7 || UDPCounterLow(data) != 9 {
		t.Fatal("data header")
	}
	if r, ok := UDPReceiver(AppendUDPResp(nil, 5, []byte("msg2"))); !ok || r != 5 {
		t.Fatal("resp header")
	}
	if _, ok := UDPReceiver(AppendUDPInit(nil, 1, []byte("msg1"))); ok {
		t.Fatal("init has no receiver")
	}
}

// Peers choose every byte these parsers see. None may panic, and what one
// accepts encodes back to the bytes it read, which may be followed by a later
// version's fields.
func FuzzLinkMessages(f *testing.F) {
	f.Add(AppendHello(nil, Hello{Network: [16]byte{1}, Edge: [16]byte{2}, Candidate: [16]byte{3}, Target: []byte{10, 0, 0, 1}}))
	f.Add(AppendHelloAck(nil))
	f.Add(AppendCredit(nil, 1<<20))
	f.Add(AppendClose(nil, CloseCredit))
	f.Add([]byte{UDPData, 0, 0, 0, 1, 0, 0, 0, 2})
	f.Add([]byte{0x80, 0, 0, 1, 0x23, 0x8b})
	f.Add(AppendPing(nil, 7, 6))
	f.Add(AppendPong(nil, 7))
	f.Add(AppendSelection(nil, Selection{Kind: MsgCommit, Term: [16]byte{1}, Sequence: 2}))
	f.Add(AppendPath(nil, true, "192.0.2.1:9"))
	f.Add(AppendRetire(nil, [32]byte{1}, false))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if nonce, last, err := ParsePing(raw); err == nil && !bytes.HasPrefix(raw, AppendPing(nil, nonce, last)) {
			t.Fatal("PING does not encode back")
		}
		if nonce, err := ParsePong(raw); err == nil && !bytes.HasPrefix(raw, AppendPong(nil, nonce)) {
			t.Fatal("PONG does not encode back")
		}
		if s, err := ParseSelection(raw); err == nil && !bytes.HasPrefix(raw, AppendSelection(nil, s)) {
			t.Fatal("selection does not encode back")
		}
		if ack, observed, err := ParsePath(raw); err == nil && !bytes.Equal(AppendPath(nil, ack, observed), raw) {
			t.Fatal("PATH does not encode back")
		}
		if id, ack, err := ParseRetire(raw); err == nil && !bytes.HasPrefix(raw, AppendRetire(nil, id, ack)) {
			t.Fatal("RETIRE does not encode back")
		}
		if nonce, reply, err := ParseSizeProbe(raw); err == nil && !bytes.Equal(AppendSizeProbe(nil, nonce, reply)[:9], raw[:9]) {
			t.Fatal("SIZEPROBE does not encode back")
		}
		if h, err := ParseHello(raw); err == nil && !bytes.HasPrefix(raw, AppendHello(nil, h)) {
			t.Fatal("HELLO does not encode back")
		}
		if ParseHelloAck(raw) == nil && !bytes.HasPrefix(raw, AppendHelloAck(nil)) {
			t.Fatal("HELLO_ACK does not encode back")
		}
		if limit, err := ParseCredit(raw); err == nil && !bytes.HasPrefix(raw, AppendCredit(nil, limit)) {
			t.Fatal("CREDIT does not encode back")
		}
		if reason, err := ParseClose(raw); err == nil && !bytes.HasPrefix(raw, AppendClose(nil, reason)) {
			t.Fatal("CLOSE does not encode back")
		}
		if len(raw) >= StreamHeaderSize {
			if index, size, err := ParseStreamHeader(raw[:StreamHeaderSize]); err == nil {
				header := make([]byte, StreamHeaderSize)
				PutStreamHeader(header, index, size)
				if !bytes.Equal(header, raw[:StreamHeaderSize]) {
					t.Fatal("stream header does not encode back")
				}
			}
		}
		UDPReceiver(raw)
	})
}

func TestShortTCP(t *testing.T) {
	for _, i := range []uint16{1, 511, 512, 1023} {
		for _, size := range []int{17, 255, 256, 1417, MaxStreamBody} {
			var h [3]byte
			PutShortTCP(h[:], i, size)
			if got, n, err := ParseShortTCP(h[:]); err != nil || got != i || n != size {
				t.Fatalf("%x: %d %d %v", h, got, n, err)
			}
		}
	}
	for _, raw := range [][]byte{{}, {1, 2}, {0, 0, 17}, {0, 64, 16}, {255, 255, 255}} {
		if _, _, err := ParseShortTCP(raw); err == nil {
			t.Fatalf("accepted %x", raw)
		}
	}
	if i, n, err := ParseShortTCP([]byte{0, 0, 0}); i != 0 || n != 0 || err != nil {
		t.Fatal("rejected escape")
	}
}

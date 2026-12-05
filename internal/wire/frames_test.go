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
	if err := ParseHelloAck(AppendHelloAck(nil)); err != nil {
		t.Fatal(err)
	}
	limit, err := ParseCredit(AppendCredit(nil, 256<<10))
	if err != nil || limit != 256<<10 {
		t.Fatal(limit, err)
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
// accepts encodes back to the same bytes.
func FuzzLinkMessages(f *testing.F) {
	f.Add(AppendHello(nil, Hello{Network: [16]byte{1}, Edge: [16]byte{2}, Candidate: [16]byte{3}, Target: []byte{10, 0, 0, 1}}))
	f.Add(AppendHelloAck(nil))
	f.Add(AppendCredit(nil, 1<<20))
	f.Add(AppendClose(nil, CloseCredit))
	f.Add([]byte{UDPData, 0, 0, 0, 1, 0, 0, 0, 2})
	f.Add([]byte{0x80, 0, 0, 1, 0x23, 0x8b})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if h, err := ParseHello(raw); err == nil && !bytes.Equal(AppendHello(nil, h), raw) {
			t.Fatal("HELLO does not encode back")
		}
		if ParseHelloAck(raw) == nil && !bytes.Equal(AppendHelloAck(nil), raw) {
			t.Fatal("HELLO_ACK does not encode back")
		}
		if limit, err := ParseCredit(raw); err == nil && !bytes.Equal(AppendCredit(nil, limit), raw) {
			t.Fatal("CREDIT does not encode back")
		}
		if reason, err := ParseClose(raw); err == nil && !bytes.Equal(AppendClose(nil, reason), raw) {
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

package packet_test

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/eddiexyang/graphnet/internal/packet"
	"github.com/eddiexyang/graphnet/internal/testutil"
)

func example() packet.Packet {
	return packet.Packet{Header: packet.Header{Network: testutil.ID(1), Source: testutil.ID(2), Destination: testutil.ID(3), HopLimit: 32, Epoch: 123, Flow: 456, Sequence: 789}, Payload: []byte{0x45, 0, 1, 2, 3}}
}
func TestRoundTrip(t *testing.T) {
	p := example()
	raw, err := p.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	v, err := packet.ParseView(raw)
	if err != nil {
		t.Fatal(err)
	}
	h := p.Header
	if v.Kind != h.Kind || v.HopLimit != h.HopLimit || v.Epoch != h.Epoch || v.Flow != h.Flow || v.Sequence != h.Sequence ||
		hex.EncodeToString(v.Network[:]) != string(h.Network) || hex.EncodeToString(v.Source[:]) != string(h.Source) ||
		hex.EncodeToString(v.Destination[:]) != string(h.Destination) || !bytes.Equal(v.Payload, p.Payload) {
		t.Fatalf("roundtrip=%+v", v)
	}
}
func TestRejectMalformed(t *testing.T) {
	raw, _ := example().MarshalBinary()
	for name, change := range map[string]func([]byte) []byte{
		"short":            func(b []byte) []byte { return b[:20] },
		"version":          func(b []byte) []byte { b[2] = 2; return b },
		"flag":             func(b []byte) []byte { b[6] = 2; return b },
		"reserved":         func(b []byte) []byte { b[7] = 1; return b },
		"hop limit":        func(b []byte) []byte { b[3] = 0; return b },
		"length":           func(b []byte) []byte { b[5]++; return b },
		"zero ID":          func(b []byte) []byte { clear(b[8:24]); return b },
		"zero source":      func(b []byte) []byte { clear(b[24:40]); return b },
		"zero destination": func(b []byte) []byte { clear(b[40:56]); return b },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := packet.ParseView(change(bytes.Clone(raw))); err == nil {
				t.Fatal("accepted malformed frame")
			}
		})
	}
}

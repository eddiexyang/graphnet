package wire

import (
	"bytes"
	"testing"
)

func exampleOverlay() (OverlayHeader, []byte) {
	return OverlayHeader{Network: [16]byte{15: 1}, Source: [16]byte{15: 2}, Destination: [16]byte{15: 3}, HopLimit: 32, Epoch: 123, Flow: 456, Sequence: 789}, []byte{0x45, 0, 1, 2, 3}
}

func TestOverlayRoundTrip(t *testing.T) {
	h, payload := exampleOverlay()
	raw, err := AppendOverlay(nil, h, payload)
	if err != nil {
		t.Fatal(err)
	}
	got, gotPayload, err := ParseOverlay(raw)
	if err != nil {
		t.Fatal(err)
	}
	if got != h || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("roundtrip=%+v %x", got, gotPayload)
	}
}

func TestOverlayRejectsMalformed(t *testing.T) {
	h, payload := exampleOverlay()
	raw, _ := AppendOverlay(nil, h, payload)
	for name, change := range map[string]func([]byte) []byte{
		"short":            func(b []byte) []byte { return b[:20] },
		"version":          func(b []byte) []byte { b[2] = 2; return b },
		"kind":             func(b []byte) []byte { b[6] = 2; return b },
		"reserved":         func(b []byte) []byte { b[7] = 1; return b },
		"hop limit":        func(b []byte) []byte { b[3] = 0; return b },
		"length":           func(b []byte) []byte { b[5]++; return b },
		"zero network":     func(b []byte) []byte { clear(b[8:24]); return b },
		"zero source":      func(b []byte) []byte { clear(b[24:40]); return b },
		"zero destination": func(b []byte) []byte { clear(b[40:56]); return b },
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := ParseOverlay(change(bytes.Clone(raw))); err == nil {
				t.Fatal("accepted malformed frame")
			}
		})
	}
}

func FuzzParseOverlay(f *testing.F) {
	h, payload := exampleOverlay()
	raw, _ := AppendOverlay(nil, h, payload)
	f.Add(raw)
	f.Fuzz(func(t *testing.T, frame []byte) {
		h, payload, err := ParseOverlay(frame)
		if err != nil {
			return
		}
		again, err := AppendOverlay(nil, h, payload)
		if err != nil || !bytes.Equal(again, frame) {
			t.Fatalf("reencode mismatch: %v", err)
		}
	})
}

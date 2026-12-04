package wire

import (
	"bytes"
	"testing"
)

func exampleOverlay() (OverlayHeader, []byte) {
	return OverlayHeader{Network: [16]byte{15: 1}, Source: [16]byte{15: 2}, Destination: [16]byte{15: 3}, HopLimit: 32}, []byte{0x45, 0, 1, 2, 3}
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

// The 50-byte header, byte for byte.
func TestOverlayLayout(t *testing.T) {
	h, payload := exampleOverlay()
	h.Kind = OverlaySessionReplay
	raw, err := AppendOverlay(nil, h, payload)
	if err != nil {
		t.Fatal(err)
	}
	want := append([]byte{1, 32}, h.Network[:]...)
	want = append(want, h.Source[:]...)
	want = append(want, h.Destination[:]...)
	want = append(want, payload...)
	if !bytes.Equal(raw, want) {
		t.Fatalf("frame %x, want %x", raw, want)
	}
}

func TestOverlayRejectsMalformed(t *testing.T) {
	h, payload := exampleOverlay()
	raw, _ := AppendOverlay(nil, h, payload)
	for name, change := range map[string]func([]byte) []byte{
		"short":            func(b []byte) []byte { return b[:20] },
		"no payload":       func(b []byte) []byte { return b[:OverlayHeaderSize] },
		"kind":             func(b []byte) []byte { b[0] = 2; return b },
		"hop limit":        func(b []byte) []byte { b[1] = 0; return b },
		"zero network":     func(b []byte) []byte { clear(b[2:18]); return b },
		"zero source":      func(b []byte) []byte { clear(b[18:34]); return b },
		"zero destination": func(b []byte) []byte { clear(b[34:50]); return b },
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

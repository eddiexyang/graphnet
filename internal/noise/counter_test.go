package noise

import "testing"

func TestCounter24(t *testing.T) {
	const step = 1 << 24
	for _, expected := range []uint64{step - 1, step, step + 1, step * 400, step*1000000 + 77} {
		o := DatagramOpener{highest: expected}
		for _, n := range []uint64{expected - ReplayWindow, expected - 1, expected, expected + step/2 - 1, expected + step/2} {
			if got := o.Counter24(uint32(n) & (step - 1)); got != n {
				t.Fatalf("expected %d, got %d instead of %d", expected, got, n)
			}
		}
	}
}

func TestCounter24Sync(t *testing.T) {
	s, _ := NewDatagramSealer(AES128GCM, [32]byte{})
	o, _ := NewDatagramOpener(AES128GCM, [32]byte{})
	const n uint64 = 1<<36 + 17
	send := func(actual, guessed uint64, forge bool) error {
		b := s.Seal(nil, actual, nil, []byte{1})
		if forge {
			b[0] ^= 1
		}
		_, _, err := o.Open(guessed, nil, b)
		return err
	}
	if send(n, o.Counter24(17), false) == nil || send(n, n, true) == nil || o.highest != 0 {
		t.Fatal("invalid sync accepted")
	}
	if send(n, n, false) != nil || send(n+1, o.Counter24(18), false) != nil {
		t.Fatal("full counter did not resync")
	}
	if send(n, n, false) != ErrReplay || send(n-ReplayWindow, n-ReplayWindow, false) != ErrReplay {
		t.Fatal("replay accepted")
	}
}

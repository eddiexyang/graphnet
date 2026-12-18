package noise

import "errors"

// StreamSealer and StreamOpener protect one direction of a Link on an ordered
// carrier (TCP, WS): the nonce is the message's position, never sent.
type StreamSealer struct {
	a aead
	n uint64
}

type StreamOpener struct {
	a aead
	n uint64
}

func NewStreamSealer(s Suite, key [32]byte) (*StreamSealer, error) {
	a, err := newAEAD(s, key)
	return &StreamSealer{a: a}, err
}

func NewStreamOpener(s Suite, key [32]byte) (*StreamOpener, error) {
	a, err := newAEAD(s, key)
	return &StreamOpener{a: a}, err
}

// Seal appends the sealed plaintext to dst. It is not safe for concurrent use.
func (s *StreamSealer) Seal(dst, ad, plaintext []byte) []byte {
	dst = s.a.seal(dst, s.n, ad, plaintext)
	s.n++
	return dst
}

// Open opens the next message in place. A message that fails ends the
// Link: the positions of both sides no longer agree.
func (o *StreamOpener) Open(ad, ciphertext []byte) ([]byte, error) {
	plaintext, err := o.a.open(ciphertext[:0], o.n, ad, ciphertext)
	if err == nil {
		o.n++
	}
	return plaintext, err
}

// DatagramSealer and DatagramOpener protect one direction of a Link on UDP:
// each message carries the low 32 bits of its 64-bit counter.
type DatagramSealer struct {
	a aead
	n uint64
}

func NewDatagramSealer(s Suite, key [32]byte) (*DatagramSealer, error) {
	a, err := newAEAD(s, key)
	return &DatagramSealer{a: a}, err
}

// Next reserves the next counter; its low 32 bits go in the message header,
// which is the additional data of Seal.
func (s *DatagramSealer) Next() uint64 {
	n := s.n
	s.n++
	return n
}

// Seal appends the plaintext sealed under counter n to dst.
func (s *DatagramSealer) Seal(dst []byte, n uint64, ad, plaintext []byte) []byte {
	return s.a.seal(dst, n, ad, plaintext)
}

// ReplayWindow is how far behind the highest counter a message may arrive.
const ReplayWindow = 2048

var ErrReplay = errors.New("replayed or stale message")

type DatagramOpener struct {
	a aead
	// highest is the highest authenticated counter plus one; zero before the
	// first. seen marks counters highest-1-i for bit i.
	highest uint64
	seen    [ReplayWindow / 64]uint64
}

func NewDatagramOpener(s Suite, key [32]byte) (*DatagramOpener, error) {
	a, err := newAEAD(s, key)
	return &DatagramOpener{a: a}, err
}

// Counter reconstructs a message's counter from its low 32 bits: the value
// nearest the next expected counter.
func (o *DatagramOpener) Counter(low uint32) uint64 {
	expected := o.highest
	c := expected&^0xFFFFFFFF | uint64(low)
	switch {
	case c+1<<31 <= expected:
		c += 1 << 32
	case c > expected+1<<31 && c >= 1<<32:
		c -= 1 << 32
	}
	return c
}

// Open opens a message with counter n in place, and records n only once the
// message authenticated. It reports whether n is the highest counter yet, for
// roaming.
func (o *DatagramOpener) Open(n uint64, ad, ciphertext []byte) ([]byte, bool, error) {
	if !o.fresh(n) {
		return nil, false, ErrReplay
	}
	plaintext, err := o.a.open(ciphertext[:0], n, ad, ciphertext)
	if err != nil {
		return nil, false, err
	}
	return plaintext, o.record(n), nil
}

func (o *DatagramOpener) fresh(n uint64) bool {
	if n >= o.highest {
		return true
	}
	behind := o.highest - 1 - n
	return behind < ReplayWindow && o.seen[behind/64]&(1<<(behind%64)) == 0
}

func (o *DatagramOpener) record(n uint64) bool {
	if n < o.highest {
		behind := o.highest - 1 - n
		o.seen[behind/64] |= 1 << (behind % 64)
		return false
	}
	shift := n + 1 - o.highest
	o.highest = n + 1
	o.shift(shift)
	o.seen[0] |= 1
	return true
}

// shift moves the window by n counters.
func (o *DatagramOpener) shift(n uint64) {
	if n >= ReplayWindow {
		clear(o.seen[:])
		return
	}
	words, rest := int(n/64), uint(n%64)
	if words > 0 {
		copy(o.seen[words:], o.seen[:len(o.seen)-words])
		clear(o.seen[:words])
	}
	if rest > 0 {
		for i := len(o.seen) - 1; i > 0; i-- {
			o.seen[i] = o.seen[i]<<rest | o.seen[i-1]>>(64-rest)
		}
		o.seen[0] <<= rest
	}
}

// Counter24 unwraps a compact packet number around the next expected one.
// Heartbeats pass their full number directly to Open, sharing this window.
func (o *DatagramOpener) Counter24(low uint32) uint64 {
	const period = 1 << 24
	expected := o.highest
	c := expected&^(period-1) | uint64(low)&(period-1)
	if c <= expected && expected-c >= period/2 && c <= ^uint64(0)-period {
		return c + period
	}
	if c > expected && c-expected > period/2 && c >= period {
		return c - period
	}
	return c
}

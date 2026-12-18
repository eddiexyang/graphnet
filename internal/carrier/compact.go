package carrier

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// A datagram keeps its full handshake index even if its short alias is
// exhausted or declined. The hub owns both maps under the same lock.
func (d *Datagram) ReserveCompact() uint16 {
	h := d.hub
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.peers[d.index] != d {
		return 0
	}
	if d.short != 0 {
		return d.short
	}
	if h.short == nil {
		h.short = make(map[uint16]*Datagram)
	}
	if len(h.short) >= wire.MaxUDPIndex {
		return 0
	}
	var seed [32]byte
	rand.Read(seed[:])
	var i uint16
	for n := 0; n < 16+wire.MaxUDPIndex; n++ {
		if n < 16 {
			i = binary.BigEndian.Uint16(seed[2*n:]) & wire.MaxUDPIndex
		} else {
			i = i%wire.MaxUDPIndex + 1
		}
		if i != 0 && h.short[i] == nil {
			h.short[i] = d
			d.short = i
			return i
		}
	}
	return 0
}

func (d *Datagram) ReleaseCompact() {
	d.hub.mu.Lock()
	defer d.hub.mu.Unlock()
	if d.hub.short[d.short] == d {
		delete(d.hub.short, d.short)
	}
	d.short = 0
}

// Short stream aliases are never reused. Keeping the full index of a
// retired alias lets dispatch discard late frames like ordinary long frames.
func (l *StreamLink) ReserveCompact() uint16 {
	s := l.stream
	s.mu.Lock()
	defer s.mu.Unlock()
	first, last := uint16(1), uint16(511)
	if l.index&wire.IndexHighBit != 0 {
		first, last = 512, 1023
	}
	for i := first; i <= last; i++ {
		if s.aliases[i] == 0 || s.aliases[i] == l.index {
			s.aliases[i] = l.index
			return i
		}
	}
	return 0
}

// EnableCompact is called after authenticating the peer's Noise parameters.
// The dispatch goroutine can see the switch immediately after message 2.
func (l *StreamLink) EnableCompact(i uint16) bool {
	s := l.stream
	s.mu.Lock()
	defer s.mu.Unlock()
	if i == 0 || i > wire.MaxTCPIndex || (i >= 512) != (l.index&wire.IndexHighBit != 0) || s.links[l.index] != l {
		return false
	}
	if current := s.aliases[i]; current != 0 && current != l.index {
		return false
	}
	s.aliases[i] = l.index
	if !s.enabled {
		s.enabled = true
		close(s.negotiated)
	}
	return true
}

var errCompact = errors.New("invalid compact TCP framing")

// Read headers without consuming a partial frame behind a completed one.
// Return the wire header size, alias and body size. Header -1 means switch.
func (s *Stream) peekFrame(ctx context.Context, more bool) (int, uint16, int, error) {
	need := 4
	if s.readCompact {
		need = 3
	}
	if more && s.reader.Buffered() < need {
		return 0, 0, 0, nil
	}
	b, err := s.reader.Peek(need)
	if err != nil {
		if len(b) != 0 && err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, 0, 0, err
	}
	offset := 0
	if s.readCompact {
		i, n, err := wire.ParseShortTCP(b)
		if err != nil || i != 0 {
			return 3, i, n, err
		}
		offset = 3
	} else if binary.BigEndian.Uint32(b) == 0 {
		if more {
			return 0, 0, 0, nil
		}
		select {
		case <-s.negotiated:
		case <-ctx.Done():
			return 0, 0, 0, ctx.Err()
		case <-s.done:
			return 0, 0, 0, errStreamClosed
		case <-time.After(10 * time.Second):
			return 0, 0, 0, errCompact
		}
		s.reader.Discard(4)
		s.readCompact = true
		return -1, 0, 0, nil
	}
	size := offset + wire.StreamHeaderSize
	if more && s.reader.Buffered() < size {
		return 0, 0, 0, nil
	}
	b, err = s.reader.Peek(size)
	if err == io.EOF {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		return 0, 0, 0, err
	}
	_, n, err := wire.ParseStreamHeader(b[offset:])
	return size, 0, n, err
}

// Restore the six-byte internal envelope without moving the body. The high
// bit of its length marks a short header (wire lengths never reach 32768).
func (s *Stream) readFrame(header int, alias uint16, n int) (*packetbuf.Buffer, error) {
	var index uint32
	if alias != 0 {
		s.mu.Lock()
		index = s.aliases[alias]
		s.mu.Unlock()
		if index == 0 {
			return nil, errCompact
		}
	}
	frame := packetbuf.Get(wire.StreamHeaderSize + n)
	dst := frame.Data
	if alias != 0 {
		s.reader.Discard(header)
		wire.PutStreamHeader(dst, index, n|0x8000)
		dst = dst[wire.StreamHeaderSize:]
	} else if header > wire.StreamHeaderSize {
		s.reader.Discard(3)
	}
	if _, err := io.ReadFull(s.reader, dst); err != nil {
		frame.Release()
		return nil, err
	}
	return frame, nil
}

// SendCompact switches exactly once per direction, under the same lock
// used for concurrent long frames on pooled connections.
func (l *StreamLink) SendCompact(ctx context.Context, frames []byte) error {
	return l.stream.writeMode(ctx, frames, true)
}

func (s *Stream) writeLocked(frames []byte, compact bool) error {
	if compact && !s.writeCompact {
		if err := writeFull(s.conn, []byte{0, 0, 0, 0}); err != nil {
			return err
		}
		s.writeCompact = true
	}
	if !compact && s.writeCompact {
		for len(frames) > 0 {
			if len(frames) < 6 {
				return errCompact
			}
			_, n, err := wire.ParseStreamHeader(frames)
			if err != nil || len(frames) < 6+n {
				return errCompact
			}
			if err := writeFull(s.conn, []byte{0, 0, 0}); err != nil {
				return err
			}
			if err := writeFull(s.conn, frames[:6+n]); err != nil {
				return err
			}
			frames = frames[6+n:]
		}
		return nil
	}
	return writeFull(s.conn, frames)
}

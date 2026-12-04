package link

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/noisev2"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// NoiseSubstream carries length-framed, AEAD-authenticated records on one ordered
// QUIC stream derived from an authenticated NoiseChannel's Noise session. It holds
// zero persistent read/write buffers while idle or backpressured, borrowing
// pooled packetbuf storage only for the active record in flight.
type NoiseSubstream struct {
	raw        *carrier.QUICSubstream
	cipher     *noisev2.SubstreamCipher
	sendMu     sync.Mutex
	readMu     sync.Mutex
	hdr        [4]byte
	hdrRead    uint8
	pending    *packetbuf.Buffer
	pendingOff int
}

func newSubstream(raw *carrier.QUICSubstream, session *noisev2.Session) (*NoiseSubstream, error) {
	cipher, err := session.NewSubstreamCipher(raw.StreamID())
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &NoiseSubstream{
		raw:    raw,
		cipher: cipher,
	}, nil
}

func (s *NoiseSubstream) StreamID() uint64 { return s.raw.StreamID() }

func (s *NoiseSubstream) SetPriority(urgency int8, incremental bool) {
	s.raw.SetPriority(urgency, incremental)
}

func (s *NoiseSubstream) SetReadDeadline(t time.Time) error  { return s.raw.SetReadDeadline(t) }
func (s *NoiseSubstream) SetWriteDeadline(t time.Time) error { return s.raw.SetWriteDeadline(t) }
func (s *NoiseSubstream) CloseWrite() error                  { return s.raw.CloseWrite() }

func (s *NoiseSubstream) Cancel(code uint64) {
	s.raw.Cancel(code)
	if s.readMu.TryLock() {
		if s.pending != nil {
			s.pending.Release()
			s.pending = nil
			s.pendingOff = 0
		}
		s.hdrRead = 0
		s.readMu.Unlock()
	}
}

func (s *NoiseSubstream) Close() error {
	err := s.raw.Close()
	if s.readMu.TryLock() {
		if s.pending != nil {
			s.pending.Release()
			s.pending = nil
			s.pendingOff = 0
		}
		s.hdrRead = 0
		s.readMu.Unlock()
	}
	return err
}

var substreamBatchPool = sync.Pool{
	New: func() any {
		b := make([]byte, (64<<10)+8*(4+1+noisev2.SubstreamTagSize))
		return &b
	},
}

// SendRecordChunks encrypts and writes a sequence of records in a single
// underlying stream Write call using pooled storage, reporting whether any byte
// was written before an error occurred.
func (s *NoiseSubstream) SendRecordChunks(kind byte, bodies [][]byte) (bool, error) {
	if len(bodies) == 0 {
		return false, nil
	}
	if len(bodies) == 1 {
		return s.SendRecord(kind, bodies[0])
	}
	total := 0
	for _, body := range bodies {
		total += 4 + 1 + len(body) + noisev2.SubstreamTagSize
	}
	var raw []byte
	var pooled *[]byte
	if bp := substreamBatchPool.Get().(*[]byte); len(*bp) >= total {
		pooled = bp
		raw = (*bp)[:total]
	} else {
		substreamBatchPool.Put(bp)
		raw = make([]byte, total)
	}
	if pooled != nil {
		defer substreamBatchPool.Put(pooled)
	}

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	used := 0
	var sealed uint64
	for _, body := range bodies {
		recLen := 4 + 1 + len(body) + noisev2.SubstreamTagSize
		if _, err := s.cipher.SealRecordInPlace(raw[used:used:used+recLen], kind, body); err != nil {
			s.cipher.UndoSealN(sealed)
			return false, err
		}
		used += recLen
		sealed++
	}
	n, err := s.raw.Write(raw[:used])
	if err != nil && n == 0 {
		s.cipher.UndoSealN(sealed)
		return false, err
	}
	return n > 0, err
}

// SendRecord encrypts and writes one record using pooled storage, reporting
// whether any byte was written to the underlying stream before an error occurred.
func (s *NoiseSubstream) SendRecord(kind byte, body []byte) (bool, error) {
	total := 4 + 1 + len(body) + noisev2.SubstreamTagSize
	buf := packetbuf.Get(total)
	defer buf.Release()

	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	out, err := s.cipher.SealRecordInPlace(buf.Data[:0], kind, body)
	if err != nil {
		return false, err
	}
	n, err := s.raw.Write(out)
	if err != nil && n == 0 {
		s.cipher.UndoSeal()
		return false, err
	}
	return n > 0, err
}

// SendRecordBatch encrypts and writes a batch of records on a packet substream,
// packing records into pooled 16 KiB buffers without retaining per-stream slices.
func (s *NoiseSubstream) SendRecordBatch(kind byte, bodies [][]byte) error {
	if len(bodies) == 0 {
		return nil
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()

	const batchCap = 16384
	buf := packetbuf.Get(batchCap)
	defer buf.Release()

	used := 0
	flush := func() error {
		if used == 0 {
			return nil
		}
		_, err := s.raw.Write(buf.Data[:used])
		used = 0
		return err
	}

	for _, body := range bodies {
		recLen := 4 + 1 + len(body) + noisev2.SubstreamTagSize
		if recLen > batchCap {
			if err := flush(); err != nil {
				return err
			}
			single := packetbuf.Get(recLen)
			out, err := s.cipher.SealRecordInPlace(single.Data[:0], kind, body)
			if err != nil {
				single.Release()
				return err
			}
			_, err = s.raw.Write(out)
			single.Release()
			if err != nil {
				return err
			}
			continue
		}
		if used+recLen > batchCap {
			if err := flush(); err != nil {
				return err
			}
		}
		_, err := s.cipher.SealRecordInPlace(buf.Data[used:used:used+recLen], kind, body)
		if err != nil {
			return err
		}
		used += recLen
	}
	return flush()
}

func (s *NoiseSubstream) ReceiveOwnedRecord() (byte, []byte, *packetbuf.Buffer, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()

	for s.hdrRead < 4 {
		n, err := s.raw.Read(s.hdr[s.hdrRead:])
		s.hdrRead += uint8(n)
		if s.hdrRead == 4 {
			break
		}
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				s.hdrRead = 0
			}
			return 0, nil, nil, err
		}
	}

	if s.pending == nil {
		size := int(binary.BigEndian.Uint32(s.hdr[:]))
		if size < 1+noisev2.SubstreamTagSize || size > wire.MaxPlaintext+noisev2.SubstreamTagSize {
			s.hdrRead = 0
			return 0, nil, nil, errors.New("invalid substream frame size")
		}
		s.pending = packetbuf.Get(size)
		s.pendingOff = 0
	}

	for s.pendingOff < len(s.pending.Data) {
		n, err := s.raw.Read(s.pending.Data[s.pendingOff:])
		s.pendingOff += n
		if s.pendingOff == len(s.pending.Data) {
			break
		}
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				if s.pendingOff == 0 {
					s.pending.Release()
					s.pending = nil
				}
				return 0, nil, nil, err
			}
			s.pending.Release()
			s.pending = nil
			s.pendingOff = 0
			s.hdrRead = 0
			return 0, nil, nil, err
		}
	}

	buf := s.pending
	s.pending = nil
	s.pendingOff = 0
	s.hdrRead = 0

	kind, body, err := s.cipher.OpenInPlace(buf.Data)
	if err != nil {
		buf.Release()
		return 0, nil, nil, err
	}
	buf.Data = buf.Data[:1+len(body)]
	return kind, body, buf, nil
}

// SubstreamErrorCode extracts the peer's QUIC stream reset/stop error code.
func SubstreamErrorCode(err error) (uint64, bool) {
	return carrier.StreamErrorCode(err)
}

// SupportsSubstreams reports whether the underlying transport supports native
// multiplexed substreams.
func (c *NoiseChannel) SupportsSubstreams() bool {
	_, ok := c.conn.(*carrier.QUIC)
	return ok
}

// OpenSubstream opens an authenticated, independently encrypted substream.
func (c *NoiseChannel) OpenSubstream(ctx context.Context, urgency int8, incremental bool) (*NoiseSubstream, error) {
	q, ok := c.conn.(*carrier.QUIC)
	if !ok {
		return nil, errors.New("transport does not support substreams")
	}
	raw, err := q.OpenSubstream(ctx, urgency, incremental)
	if err != nil {
		return nil, err
	}
	return newSubstream(raw, c.session)
}

// AcceptSubstream accepts a peer-opened authenticated substream.
func (c *NoiseChannel) AcceptSubstream(ctx context.Context) (*NoiseSubstream, error) {
	q, ok := c.conn.(*carrier.QUIC)
	if !ok {
		return nil, errors.New("transport does not support substreams")
	}
	raw, err := q.AcceptSubstream(ctx)
	if err != nil {
		return nil, err
	}
	return newSubstream(raw, c.session)
}

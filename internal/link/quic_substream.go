package link

import (
	"context"
	"encoding/binary"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/wire"
)

// recordHeader is a QUIC substream record's [kind][length 2].
const recordHeader = 3

// recordBatches holds the buffers that gather a batch of records larger than
// packetbuf's largest class: up to 64 KiB of bodies in eight records.
var recordBatches = sync.Pool{New: func() any {
	b := make([]byte, 64<<10+8*recordHeader)
	return &b
}}

// RecordStream carries records [kind][length 2][body] on one QUIC stream of
// the Link's connection, which QUIC itself protects. It holds no buffer while
// idle, borrowing pooled storage only for the record in flight.
type RecordStream struct {
	raw        *carrier.QUICSubstream
	sendMu     sync.Mutex
	readMu     sync.Mutex
	hdr        [recordHeader]byte
	hdrRead    int
	pending    *packetbuf.Buffer
	pendingOff int
}

func (s *RecordStream) StreamID() uint64 { return s.raw.StreamID() }

func (s *RecordStream) SetPriority(urgency int8, incremental bool) {
	s.raw.SetPriority(urgency, incremental)
}

func (s *RecordStream) SetReadDeadline(t time.Time) error  { return s.raw.SetReadDeadline(t) }
func (s *RecordStream) SetWriteDeadline(t time.Time) error { return s.raw.SetWriteDeadline(t) }
func (s *RecordStream) CloseWrite() error                  { return s.raw.CloseWrite() }

func (s *RecordStream) Cancel(code uint64) {
	s.raw.Cancel(code)
	s.dropPending()
}

func (s *RecordStream) Close() error {
	err := s.raw.Close()
	s.dropPending()
	return err
}

func (s *RecordStream) dropPending() {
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

func appendRecord(dst []byte, kind byte, body []byte) []byte {
	dst = binary.BigEndian.AppendUint16(append(dst, kind), uint16(len(body)))
	return append(dst, body...)
}

func validRecord(body []byte) error {
	if len(body) > wire.MaxPlaintext {
		return errors.New("substream record too large")
	}
	return nil
}

// SendRecordChunks writes one record per body in a single write, reporting
// whether any byte was written before an error.
func (s *RecordStream) SendRecordChunks(kind byte, bodies [][]byte) (bool, error) {
	total := 0
	for _, body := range bodies {
		if err := validRecord(body); err != nil {
			return false, err
		}
		total += recordHeader + len(body)
	}
	var out []byte
	if total <= packetbuf.LargeSize {
		buf := packetbuf.Get(total)
		defer buf.Release()
		out = buf.Data[:0]
	} else if pooled := recordBatches.Get().(*[]byte); len(*pooled) >= total {
		defer recordBatches.Put(pooled)
		out = (*pooled)[:0]
	} else {
		recordBatches.Put(pooled)
		out = make([]byte, 0, total)
	}
	for _, body := range bodies {
		out = appendRecord(out, kind, body)
	}
	s.sendMu.Lock()
	defer s.sendMu.Unlock()
	n, err := s.raw.Write(out)
	return n > 0, err
}

// SendRecord writes one record, reporting whether any byte was written
// before an error.
func (s *RecordStream) SendRecord(kind byte, body []byte) (bool, error) {
	return s.SendRecordChunks(kind, [][]byte{body})
}

// SendRecordBatch writes records in writes of up to 16 KiB.
func (s *RecordStream) SendRecordBatch(kind byte, bodies [][]byte) error {
	const batchCap = 16 << 10
	for len(bodies) > 0 {
		n, size := 0, 0
		for n < len(bodies) && (n == 0 || size+recordHeader+len(bodies[n]) <= batchCap) {
			size += recordHeader + len(bodies[n])
			n++
		}
		if _, err := s.SendRecordChunks(kind, bodies[:n]); err != nil {
			return err
		}
		bodies = bodies[n:]
	}
	return nil
}

// ReceiveOwnedRecord reads the next record. A read deadline leaves a
// partly read record to be finished by the next call.
func (s *RecordStream) ReceiveOwnedRecord() (byte, []byte, *packetbuf.Buffer, error) {
	s.readMu.Lock()
	defer s.readMu.Unlock()
	for s.hdrRead < recordHeader {
		n, err := s.raw.Read(s.hdr[s.hdrRead:])
		s.hdrRead += n
		if s.hdrRead == recordHeader {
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
		size := int(binary.BigEndian.Uint16(s.hdr[1:]))
		if size > wire.MaxPlaintext {
			s.hdrRead = 0
			return 0, nil, nil, errors.New("invalid substream record size")
		}
		s.pending = packetbuf.Get(1 + size)
		s.pending.Data[0] = s.hdr[0]
		s.pendingOff = 1
	}
	for s.pendingOff < len(s.pending.Data) {
		n, err := s.raw.Read(s.pending.Data[s.pendingOff:])
		s.pendingOff += n
		if s.pendingOff == len(s.pending.Data) {
			break
		}
		if err != nil {
			if !errors.Is(err, os.ErrDeadlineExceeded) {
				s.pending.Release()
				s.pending = nil
				s.pendingOff = 0
				s.hdrRead = 0
			}
			return 0, nil, nil, err
		}
	}
	buf := s.pending
	s.pending, s.pendingOff, s.hdrRead = nil, 0, 0
	return buf.Data[0], buf.Data[1:], buf, nil
}

// SubstreamErrorCode extracts the peer's QUIC stream reset or stop code.
func SubstreamErrorCode(err error) (uint64, bool) {
	return carrier.StreamErrorCode(err)
}

// Migrate moves a QUIC Link this side dialed to a fresh socket.
func (c *NoiseChannel) Migrate(ctx context.Context) error {
	q, ok := c.conn.(*carrier.QUIC)
	if !ok {
		return errors.New("only a QUIC Link migrates")
	}
	return q.Migrate(ctx)
}

// SupportsSubstreams reports a QUIC Link, whose connection carries other
// streams beside stream 0.
func (c *NoiseChannel) SupportsSubstreams() bool {
	_, ok := c.conn.(*carrier.QUIC)
	return ok
}

func (c *NoiseChannel) OpenSubstream(ctx context.Context, urgency int8, incremental bool) (*RecordStream, error) {
	q, ok := c.conn.(*carrier.QUIC)
	if !ok {
		return nil, errors.New("carrier does not support substreams")
	}
	raw, err := q.OpenSubstream(ctx, urgency, incremental)
	if err != nil {
		return nil, err
	}
	return &RecordStream{raw: raw}, nil
}

func (c *NoiseChannel) AcceptSubstream(ctx context.Context) (*RecordStream, error) {
	q, ok := c.conn.(*carrier.QUIC)
	if !ok {
		return nil, errors.New("carrier does not support substreams")
	}
	raw, err := q.AcceptSubstream(ctx)
	if err != nil {
		return nil, err
	}
	return &RecordStream{raw: raw}, nil
}

package quic

import (
	"errors"
	"slices"
	"sync"

	"github.com/eddiexyang/graphnet/internal/quic/internal/protocol"
	list "github.com/eddiexyang/graphnet/internal/quic/internal/utils/linkedlist"
)

const streamSlabSize = 4 << 10

var streamSlabPool = sync.Pool{
	New: func() any {
		b := make([]byte, streamSlabSize)
		return &b
	},
}

func allocCompactData(src []byte, allowTrailingCap bool) ([]byte, func()) {
	if len(src) == 0 {
		return nil, nil
	}
	if !allowTrailingCap || len(src) >= streamSlabSize {
		return slices.Clone(src), nil
	}
	bufp := streamSlabPool.Get().(*[]byte)
	b := (*bufp)[:len(src)]
	copy(b, src)
	var once sync.Once
	return b, func() {
		once.Do(func() {
			*bufp = (*bufp)[:streamSlabSize]
			streamSlabPool.Put(bufp)
		})
	}
}

// byteInterval is an interval from one ByteCount to the other
type byteInterval struct {
	Start protocol.ByteCount
	End   protocol.ByteCount
}

var byteIntervalElementPool sync.Pool

func init() {
	byteIntervalElementPool = *list.NewPool[byteInterval]()
}

type frameSorterEntry struct {
	Data   []byte
	DoneCb func()
}

type frameSorter struct {
	queue      map[protocol.ByteCount]frameSorterEntry
	readPos    protocol.ByteCount
	gaps       *list.List[byteInterval]
	tailStart  protocol.ByteCount
	tailGapEnd protocol.ByteCount
	hasTail    bool
}

var errDuplicateStreamData = errors.New("duplicate stream data")

func newFrameSorter() *frameSorter {
	s := frameSorter{
		gaps:  list.NewWithPool[byteInterval](&byteIntervalElementPool),
		queue: make(map[protocol.ByteCount]frameSorterEntry),
	}
	s.gaps.PushFront(byteInterval{Start: 0, End: protocol.MaxByteCount})
	return &s
}

func (s *frameSorter) Push(data []byte, offset protocol.ByteCount, doneCb func()) error {
	s.hasTail = false
	err := s.push(data, offset, doneCb, false, false)
	if err == errDuplicateStreamData {
		if doneCb != nil {
			doneCb()
		}
		return nil
	}
	return err
}

// PushCompact copies queued payload into compact pooled slabs (coalescing
// contiguous in-order frames) and invokes doneCb before returning so caller
// packet buffers are never retained while data waits to be read.
func (s *frameSorter) PushCompact(data []byte, offset protocol.ByteCount, doneCb func(), fin bool) error {
	if doneCb != nil {
		defer doneCb()
	}
	if len(data) == 0 {
		return nil
	}
	if s.hasTail {
		if tail, ok := s.queue[s.tailStart]; ok {
			tailEnd := s.tailStart + protocol.ByteCount(len(tail.Data))
			front := s.gaps.Front()
			if front != nil && front.Value.Start == tailEnd && offset == tailEnd &&
				offset+protocol.ByteCount(len(data)) <= front.Value.End &&
				len(tail.Data)+len(data) <= cap(tail.Data) {
				oldLen := len(tail.Data)
				tail.Data = tail.Data[:oldLen+len(data)]
				copy(tail.Data[oldLen:], data)
				s.queue[s.tailStart] = tail
				end := offset + protocol.ByteCount(len(data))
				if end >= front.Value.End {
					s.gaps.Remove(front)
					s.hasTail = false
				} else {
					front.Value.Start = end
				}
				return nil
			}
		} else {
			s.hasTail = false
		}
	}
	err := s.push(data, offset, nil, true, fin)
	if err == errDuplicateStreamData {
		return nil
	}
	return err
}

// Clear releases all queued frame buffers immediately.
func (s *frameSorter) Clear() {
	for k, entry := range s.queue {
		delete(s.queue, k)
		if entry.DoneCb != nil {
			entry.DoneCb()
		}
	}
	s.hasTail = false
}

func (s *frameSorter) push(data []byte, offset protocol.ByteCount, doneCb func(), compact bool, fin bool) error {
	if len(data) == 0 {
		return errDuplicateStreamData
	}

	start := offset
	end := offset + protocol.ByteCount(len(data))

	if end <= s.gaps.Front().Value.Start {
		return errDuplicateStreamData
	}

	startGap, startsInGap := s.findStartGap(start)
	endGap, endsInGap := s.findEndGap(startGap, end)

	startGapEqualsEndGap := startGap == endGap

	if (startGapEqualsEndGap && end <= startGap.Value.Start) ||
		(!startGapEqualsEndGap && startGap.Value.End >= endGap.Value.Start && end <= startGap.Value.Start) {
		return errDuplicateStreamData
	}

	startGapNext := startGap.Next()
	startGapEnd := startGap.Value.End // save it, in case startGap is modified
	endGapStart := endGap.Value.Start // save it, in case endGap is modified
	endGapEnd := endGap.Value.End     // save it, in case endGap is modified
	var adjustedStartGapEnd bool
	var wasCut bool

	pos := start
	var hasReplacedAtLeastOne bool
	for {
		oldEntry, ok := s.queue[pos]
		if !ok {
			break
		}
		oldEntryLen := protocol.ByteCount(len(oldEntry.Data))
		if end-pos > oldEntryLen || (hasReplacedAtLeastOne && end-pos == oldEntryLen) {
			// The existing frame is shorter than the new frame. Replace it.
			delete(s.queue, pos)
			pos += oldEntryLen
			hasReplacedAtLeastOne = true
			if oldEntry.DoneCb != nil {
				oldEntry.DoneCb()
			}
		} else {
			if !hasReplacedAtLeastOne {
				return errDuplicateStreamData
			}
			// The existing frame is longer than the new frame.
			// Cut the new frame such that the end aligns with the start of the existing frame.
			data = data[:pos-start]
			end = pos
			wasCut = true
			break
		}
	}

	if !startsInGap && !hasReplacedAtLeastOne {
		// cut the frame, such that it starts at the start of the gap
		data = data[startGap.Value.Start-start:]
		start = startGap.Value.Start
		wasCut = true
	}
	if start <= startGap.Value.Start {
		if end >= startGap.Value.End {
			// The frame covers the whole startGap. Delete the gap.
			s.gaps.Remove(startGap)
		} else {
			startGap.Value.Start = end
		}
	} else if !hasReplacedAtLeastOne {
		startGap.Value.End = start
		adjustedStartGapEnd = true
	}

	if !startGapEqualsEndGap {
		s.deleteConsecutive(startGapEnd)
		var nextGap *list.Element[byteInterval]
		for gap := startGapNext; gap.Value.End < endGapStart; gap = nextGap {
			nextGap = gap.Next()
			s.deleteConsecutive(gap.Value.End)
			s.gaps.Remove(gap)
		}
	}

	if !endsInGap && start != endGapEnd && end > endGapEnd {
		// cut the frame, such that it ends at the end of the gap
		data = data[:endGapEnd-start]
		end = endGapEnd
		wasCut = true
	}
	if end == endGapEnd {
		if !startGapEqualsEndGap {
			// The frame covers the whole endGap. Delete the gap.
			s.gaps.Remove(endGap)
		}
	} else {
		if startGapEqualsEndGap && adjustedStartGapEnd {
			// The frame split the existing gap into two.
			s.gaps.InsertAfter(byteInterval{Start: end, End: startGapEnd}, startGap)
		} else if !startGapEqualsEndGap {
			endGap.Value.Start = end
		}
	}

	if wasCut && len(data) < protocol.MinStreamFrameBufferSize {
		newData := make([]byte, len(data))
		copy(newData, data)
		data = newData
		if doneCb != nil {
			doneCb()
			doneCb = nil
		}
	}

	if s.gaps.Len() > protocol.MaxStreamFrameSorterGaps {
		return errors.New("too many gaps in received data")
	}

	if compact {
		if s.hasTail {
			if tail, ok := s.queue[s.tailStart]; ok &&
				s.tailStart+protocol.ByteCount(len(tail.Data)) == start &&
				end <= s.tailGapEnd &&
				len(tail.Data)+len(data) <= cap(tail.Data) {
				oldLen := len(tail.Data)
				tail.Data = tail.Data[:oldLen+len(data)]
				copy(tail.Data[oldLen:], data)
				s.queue[s.tailStart] = tail
				if fin || end >= s.tailGapEnd || len(tail.Data) == cap(tail.Data) {
					s.hasTail = false
				}
				return nil
			}
		}
		canGrow := !fin && startGapEqualsEndGap && end < endGapEnd && len(data) < streamSlabSize
		copied, slabDone := allocCompactData(data, canGrow)
		s.queue[start] = frameSorterEntry{Data: copied, DoneCb: slabDone}
		if canGrow && cap(copied) > len(copied) {
			s.tailStart = start
			s.tailGapEnd = endGapEnd
			s.hasTail = true
		} else {
			s.hasTail = false
		}
		return nil
	}

	s.queue[start] = frameSorterEntry{Data: data, DoneCb: doneCb}
	return nil
}

func (s *frameSorter) findStartGap(offset protocol.ByteCount) (*list.Element[byteInterval], bool) {
	for gap := s.gaps.Front(); gap != nil; gap = gap.Next() {
		if offset >= gap.Value.Start && offset <= gap.Value.End {
			return gap, true
		}
		if offset < gap.Value.Start {
			return gap, false
		}
	}
	panic("no gap found")
}

func (s *frameSorter) findEndGap(startGap *list.Element[byteInterval], offset protocol.ByteCount) (*list.Element[byteInterval], bool) {
	for gap := startGap; gap != nil; gap = gap.Next() {
		if offset >= gap.Value.Start && offset < gap.Value.End {
			return gap, true
		}
		if offset < gap.Value.Start {
			return gap.Prev(), false
		}
	}
	panic("no gap found")
}

// deleteConsecutive deletes consecutive frames from the queue, starting at pos
func (s *frameSorter) deleteConsecutive(pos protocol.ByteCount) {
	for {
		oldEntry, ok := s.queue[pos]
		if !ok {
			break
		}
		if s.hasTail && pos == s.tailStart {
			s.hasTail = false
		}
		oldEntryLen := protocol.ByteCount(len(oldEntry.Data))
		delete(s.queue, pos)
		if oldEntry.DoneCb != nil {
			oldEntry.DoneCb()
		}
		pos += oldEntryLen
	}
}

func (s *frameSorter) Pop() (protocol.ByteCount, []byte, func()) {
	entry, ok := s.queue[s.readPos]
	if !ok {
		return s.readPos, nil, nil
	}
	if s.hasTail && s.readPos == s.tailStart {
		s.hasTail = false
	}
	delete(s.queue, s.readPos)
	offset := s.readPos
	s.readPos += protocol.ByteCount(len(entry.Data))
	if s.gaps.Front().Value.End <= s.readPos {
		panic("frame sorter BUG: read position higher than a gap")
	}
	return offset, entry.Data, entry.DoneCb
}

// HasMoreData says if there is any more data queued at *any* offset.
func (s *frameSorter) HasMoreData() bool {
	return len(s.queue) > 0
}

var errTooLittleData = errors.New("too little data")

// Peek copies len(p) consecutive bytes starting at offset into p, without removing them.
// It is only possible to peek from an offset where a frame starts.
//
// If there isn't enough consecutive data available, errTooLittleData is returned.
func (s *frameSorter) Peek(offset protocol.ByteCount, p []byte) error {
	if len(p) == 0 {
		return nil
	}

	// first, check if we have enough consecutive data available
	pos := offset
	remaining := len(p)
	for remaining > 0 {
		entry, ok := s.queue[pos]
		if !ok {
			return errTooLittleData
		}
		entryLen := len(entry.Data)
		if remaining <= entryLen {
			break // enough data available
		}
		remaining -= entryLen
		pos += protocol.ByteCount(entryLen)
	}

	pos = offset
	var copied int
	for copied < len(p) {
		entry := s.queue[pos] // the entry is guaranteed to exist from the check above
		copied += copy(p[copied:], entry.Data)
		pos += protocol.ByteCount(len(entry.Data))
	}
	return nil
}

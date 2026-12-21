package hop

import (
	"sync"
	"sync/atomic"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// Keep holds the bytes an end sent that the other end has not received. It
// owns each chunk's buffer, if any, until it drops the chunk; at is where the
// chunk starts in its buffer's Data.
//
// It is the only copy of those bytes: the other end owns what it received,
// across chains, until it delivers it, and reports what it received; this end
// drops them then. So Keep holds what is in flight and no more, which the
// stream's window bounds; it has no bound of its own.
type Keep struct {
	mu     sync.Mutex
	chunks [][]byte
	owners []*packetbuf.Buffer
	at     []int
	base   uint64
	end    uint64
	closed bool
	total  *Total // the Agent's, or nil
}

// Total counts the bytes an Agent's ends keep, and the ends not closed.
type Total struct {
	bytes atomic.Uint64
	ends  atomic.Int64
}

// Bytes is the bytes the ends keep now.
func (t *Total) Bytes() uint64 { return t.bytes.Load() }

// Ends is the number of ends not closed.
func (t *Total) Ends() int { return int(t.ends.Load()) }

func (t *Total) add(n uint64) {
	if t != nil {
		t.bytes.Add(n)
	}
}

func (t *Total) sub(n uint64) {
	if t != nil && n > 0 {
		t.bytes.Add(-n)
	}
}

// NewKeep returns an empty Keep counted in total, which may be nil.
func NewKeep(total *Total) *Keep {
	if total != nil {
		total.ends.Add(1)
	}
	return &Keep{total: total}
}

// Add appends data, which must not change afterwards, and becomes an owner of
// its buffer (nil when data is not pooled), where data starts at owner.Data[at].
func (k *Keep) Add(data []byte, owner *packetbuf.Buffer, at int) {
	if len(data) == 0 {
		return
	}
	k.mu.Lock()
	if !k.closed {
		owner.Retain()
		k.chunks = append(k.chunks, data)
		k.owners = append(k.owners, owner)
		k.at = append(k.at, at)
		k.end += uint64(len(data))
		k.total.add(uint64(len(data)))
	}
	k.mu.Unlock()
}

// Release drops what the other end received.
func (k *Keep) Release(received uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	limit := min(received, k.end)
	if limit <= k.base {
		return
	}
	released := limit - k.base
	for len(k.chunks) > 0 && k.base+uint64(len(k.chunks[0])) <= limit {
		k.base += uint64(len(k.chunks[0]))
		k.owners[0].Release()
		k.chunks[0], k.owners[0] = nil, nil
		k.chunks, k.owners, k.at = k.chunks[1:], k.owners[1:], k.at[1:]
	}
	if len(k.chunks) > 0 && limit > k.base {
		k.chunks[0] = k.chunks[0][limit-k.base:]
		k.at[0] += int(limit - k.base)
		k.base = limit
	}
	k.total.sub(released)
}

// Kept is a chunk of kept bytes, which start at Owner.Data[At], or Owner is
// nil.
type Kept struct {
	Data  []byte
	Owner *packetbuf.Buffer
	At    int
}

// From returns the kept bytes from offset on, without copying, and owns
// their buffers for the caller, which releases them once it is done.
func (k *Keep) From(offset uint64) ([]Kept, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if offset < k.base || offset > k.end {
		return nil, false
	}
	var out []Kept
	position := k.base
	for i, chunk := range k.chunks {
		if offset < position+uint64(len(chunk)) {
			skip := max(offset, position) - position
			k.owners[i].Retain()
			out = append(out, Kept{chunk[skip:], k.owners[i], k.at[i] + int(skip)})
		}
		position += uint64(len(chunk))
	}
	return out, true
}

// Bounds returns the offsets of the first kept byte and of the next byte.
func (k *Keep) Bounds() (base, end uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.base, k.end
}

// Close drops every kept byte.
func (k *Keep) Close() {
	k.mu.Lock()
	if !k.closed {
		k.closed = true
		k.total.sub(k.end - k.base)
		if k.total != nil {
			k.total.ends.Add(-1)
		}
		packetbuf.ReleaseAll(k.owners)
		k.chunks, k.owners, k.at = nil, nil, nil
		k.base = k.end
	}
	k.mu.Unlock()
}

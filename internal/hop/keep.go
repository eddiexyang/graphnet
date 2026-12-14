package hop

import (
	"context"
	"math"
	"sync"
	"sync/atomic"

	"github.com/eddiexyang/graphnet/internal/packetbuf"
)

// Keep holds the bytes an end sent from the other end's delivered offset. It
// owns each chunk's buffer, if any, until it drops the chunk; at is where the
// chunk starts in its buffer's Data.
//
// It is the connection's send buffer: once the end acknowledged bytes to its
// socket, delivering them is the network's, and this end alone holds them
// until the far end delivered them. As a TCP send buffer, it holds at most
// the kernel's largest; the end reads its socket no further while it is full.
type Keep struct {
	mu     sync.Mutex
	chunks [][]byte
	owners []*packetbuf.Buffer
	at     []int
	base   uint64
	end    uint64
	closed bool
	limit  uint64
	wake   chan struct{} // closed when bytes are released
	budget *Budget       // the Agent's total, or nil
}

// defaultSendBuffer is an end's send buffer where the kernel's largest is
// unknown.
const defaultSendBuffer = 64 << 20

// NewKeep returns an empty Keep bounded by the kernel's largest send buffer,
// and by budget, which may be nil, together with the other ends sharing it.
func NewKeep(budget *Budget) *Keep {
	k := &Keep{limit: SendBuffer(), wake: make(chan struct{})}
	if budget != nil {
		budget.mu.Lock()
		limit := budget.limit
		budget.mu.Unlock()
		if limit > 0 && limit < k.limit {
			k.limit = limit
		}
		k.budget = budget
		budget.join()
	}
	return k
}

// Wait returns the room left in the end's send buffer once it is at least
// need bytes.
func (k *Keep) Wait(ctx context.Context, need int) (int, error) {
	for {
		k.mu.Lock()
		if k.closed {
			k.mu.Unlock()
			return math.MaxInt, nil
		}
		held := k.end - k.base
		wake := k.wake
		k.mu.Unlock()
		var shared <-chan struct{}
		if held+uint64(need) <= k.limit {
			room, changed := k.budget.room(held, need)
			if changed == nil {
				return int(min(room, k.limit-held, math.MaxInt)), nil
			}
			shared = changed
		}
		select {
		case <-wake:
		case <-shared:
		case <-ctx.Done():
			return 0, ctx.Err()
		}
	}
}

// wakeLocked lets writers waiting for room check again.
func (k *Keep) wakeLocked() {
	close(k.wake)
	k.wake = make(chan struct{})
}

// Add appends data, which must not change afterwards, and becomes an owner of
// its buffer (nil when data is not pooled), where data starts at owner.Data[at].
func (k *Keep) Add(data []byte, owner *packetbuf.Buffer, at int) {
	if len(data) == 0 {
		return
	}
	k.mu.Lock()
	if !k.closed {
		wasEmpty := k.end == k.base
		owner.Retain()
		k.chunks = append(k.chunks, data)
		k.owners = append(k.owners, owner)
		k.at = append(k.at, at)
		k.end += uint64(len(data))
		k.budget.add(len(data), wasEmpty)
	}
	k.mu.Unlock()
}

// Budget totals the bytes an Agent's ends keep and bounds them together under
// a hard ceiling (StreamReceiveWindow when configured, else BudgetLimit). Each
// active end may hold at most min(SendBuffer, ceiling/active), so active ends
// scale naturally with concurrency below the ceiling and share equally once
// active*SendBuffer reaches it, without idle ends shrinking their share.
type Budget struct {
	bytes  atomic.Uint64
	mu     sync.Mutex
	ends   int
	active int
	limit  uint64        // zero until first used: BudgetLimit
	wake   chan struct{} // closed when bytes are released or an active end leaves
}

func (r *Budget) add(n int, becameActive bool) {
	if r == nil {
		return
	}
	r.bytes.Add(uint64(n))
	if becameActive {
		r.mu.Lock()
		r.active++
		r.mu.Unlock()
	}
}

func (r *Budget) release(n uint64, becameIdle bool) {
	if r == nil || (n == 0 && !becameIdle) {
		return
	}
	if n > 0 {
		r.bytes.Add(-n)
	}
	r.mu.Lock()
	if becameIdle && r.active > 0 {
		r.active--
	}
	r.wakeLocked()
	r.mu.Unlock()
}

// Total is the bytes the ends keep now.
func (r *Budget) Total() uint64 { return r.bytes.Load() }

// Ends is the number of ends sharing the budget.
func (r *Budget) Ends() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.ends
}

// SetLimit bounds the total bytes the ends keep; zero keeps the default, the
// kernel's largest send buffer.
func (r *Budget) SetLimit(limit uint64) {
	if limit == 0 {
		return
	}
	r.mu.Lock()
	r.limit = limit
	r.mu.Unlock()
}

func (r *Budget) wakeLocked() {
	if r.wake != nil {
		close(r.wake)
		r.wake = nil
	}
}

// join and leave count the ends that share the bound.
func (r *Budget) join() {
	if r != nil {
		r.mu.Lock()
		r.ends++
		r.mu.Unlock()
	}
}

func (r *Budget) leave() {
	if r != nil {
		r.mu.Lock()
		r.ends--
		r.wakeLocked()
		r.mu.Unlock()
	}
}

// room reports how many more bytes an end that keeps held may keep, when that
// is at least need, and otherwise a channel closed when it may have changed.
func (r *Budget) room(held uint64, need int) (uint64, <-chan struct{}) {
	if r == nil {
		return math.MaxUint64, nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.limit == 0 {
		r.limit = BudgetLimit()
	}
	active := r.active
	if held == 0 {
		active++
	}
	share := r.limit / uint64(max(active, 1))
	room := uint64(0)
	if share > held {
		room = share - held
	}
	if held == 0 {
		// An end that holds nothing always keeps its first bytes.
		room = max(room, uint64(need))
	}
	if room >= uint64(need) {
		return room, nil
	}
	if r.wake == nil {
		r.wake = make(chan struct{})
	}
	return 0, r.wake
}

// Release drops what the other end delivered.
func (k *Keep) Release(delivered uint64) {
	k.mu.Lock()
	defer k.mu.Unlock()
	limit := min(delivered, k.end)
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
	k.budget.release(released, k.base == k.end)
	k.wakeLocked()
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

// Close drops every kept byte and leaves the budget.
func (k *Keep) Close() {
	k.mu.Lock()
	if !k.closed {
		k.closed = true
		held := k.end - k.base
		k.budget.release(held, held > 0)
		packetbuf.ReleaseAll(k.owners)
		k.chunks, k.owners, k.at = nil, nil, nil
		k.base = k.end
		k.wakeLocked()
		k.budget.leave()
	}
	k.mu.Unlock()
}

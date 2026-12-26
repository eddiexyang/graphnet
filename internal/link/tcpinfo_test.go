package link

import (
	"sync"
	"testing"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/model"
)

// tcpPipe is a pipe channel over a TCP connection whose counts the test
// sets; once closed, the connection reports nothing, as a closed socket.
type tcpPipe struct {
	*pipeChannel
	mu     sync.Mutex
	info   carrier.TCPInfo
	closed bool
}

func (c *tcpPipe) TCPInfo() (carrier.TCPInfo, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.info, !c.closed
}

func (c *tcpPipe) Close() error {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	return c.pipeChannel.Close()
}

func (c *tcpPipe) set(retrans uint64) {
	c.mu.Lock()
	c.info = carrier.TCPInfo{Fields: carrier.TCPRetransSegs, RetransSegs: uint32(retrans)}
	c.mu.Unlock()
}

// A Link keeps its connection's last counts after the connection closes: it
// reads them as it closes, so what the kernel counted after the last report
// is not lost to the Link's settled counters.
func TestLinkKeepsItsConnectionsLastCounts(t *testing.T) {
	a, _ := pipePair()
	channel := &tcpPipe{pipeChannel: a}
	channel.set(3)
	l := newTestLink(t, channel, Options{})
	if c := l.Counters(); !c.TCP || c.TCPCounters.RetransSegs != 3 {
		t.Fatalf("counters %+v, want 3 retransmitted segments", c.TCPCounters)
	}
	channel.set(8) // after the last report
	l.Close()
	if c := l.Counters(); !c.TCP || c.TCPCounters.RetransSegs != 8 || c.TCPCounters.Fields != model.TCPRetransSegs {
		t.Fatalf("counters after close %+v (TCP %v), want 8 retransmitted segments", c.TCPCounters, c.TCP)
	}
}

// The fields the kernel filled carry over to the Link's counts, and only
// those.
func TestLinkTCPInfoKeepsTheKernelsFields(t *testing.T) {
	withoutRTO := carrier.TCPSndCwnd | carrier.TCPRetransSegs | carrier.TCPRetransBytes | carrier.TCPDSACKDups | carrier.TCPDataSegsOut | carrier.TCPBytesSent
	got := addTCPInfo(nil, carrier.TCPInfo{}, carrier.TCPInfo{Fields: withoutRTO, RetransSegs: 4, SndCwnd: 10})
	want := model.TCPSndCwnd | model.TCPRetransSegs | model.TCPRetransBytes | model.TCPDSACKDups | model.TCPDataSegsOut | model.TCPBytesSent
	if got.Fields != want || got.RetransSegs != 4 || got.SndCwnd != 10 {
		t.Fatalf("model fields %b %+v, want %b", got.Fields, got, want)
	}
	if all := addTCPInfo(nil, carrier.TCPInfo{}, carrier.TCPInfo{Fields: withoutRTO | carrier.TCPRTOs | carrier.TCPRTORecoveries | carrier.TCPRTOTime}); all.Fields != want|model.TCPRTOs|model.TCPRTORecoveries|model.TCPRTOTime {
		t.Fatalf("model fields %b with every field", all.Fields)
	}
}

// The kernel keeps some counts in 16 or 32 bits, which wrap: the Link's sums
// grow by what each grew, past a wrap too, exactly and never backwards, as
// long as a count grew less than its width between two reads. The first read
// counts from 0, and a closed connection leaves the sums as they were.
func TestLinkTCPCountsCrossTheKernelsWidths(t *testing.T) {
	const u16, u32 = 1 << 16, 1 << 32
	every := carrier.TCPRTOs | carrier.TCPRTORecoveries | carrier.TCPRTOTime | carrier.TCPRetransSegs | carrier.TCPDataSegsOut | carrier.TCPDSACKDups | carrier.TCPRetransBytes | carrier.TCPBytesSent
	// What the counts really reached at each read: 16-bit ones twice past
	// 2^16, 32-bit ones twice past 2^32, each by less than its width per read.
	short := []uint64{u16 - 6, u16 - 1, u16 + 3, 100000, 2*u16 + 5, 180000}
	long := []uint64{u32 - 10, u32 + 5, u32 + u32/2, 2*u32 + 1, 2*u32 + u32/2 + 100, 3*u32 + 7}
	var c tcpCounts
	var previous model.TCPCounters
	for i := range short {
		n, m := short[i], long[i]
		reading := carrier.TCPInfo{
			Fields: every, RTOs: uint16(n), RTORecoveries: uint16(n - 1),
			RTOTimeMs: uint32(m), RetransSegs: uint32(m), DataSegsOut: uint32(m + 1), DSACKDups: uint32(m - 2),
			RetransBytes: 1448 * m, BytesSent: 4096 * m,
		}
		got := c.read(reading, true).TCPCounters
		want := model.TCPCounters{
			Fields: got.Fields, RTOs: n, RTORecoveries: n - 1,
			RTOTimeMs: m, RetransSegs: m, DataSegsOut: m + 1, DSACKDups: m - 2,
			RetransBytes: 1448 * m, BytesSent: 4096 * m,
		}
		if got != want {
			t.Fatalf("read %d: sums %+v, want %+v", i, got, want)
		}
		if got.RTOs < previous.RTOs || got.RTORecoveries < previous.RTORecoveries || got.RTOTimeMs < previous.RTOTimeMs ||
			got.RetransSegs < previous.RetransSegs || got.DataSegsOut < previous.DataSegsOut || got.DSACKDups < previous.DSACKDups {
			t.Fatalf("read %d: sums went back from %+v to %+v", i, previous, got)
		}
		previous = got
	}
	if got := c.read(carrier.TCPInfo{}, false).TCPCounters; got != previous {
		t.Fatalf("sums after the connection closed %+v, want %+v", got, previous)
	}
}

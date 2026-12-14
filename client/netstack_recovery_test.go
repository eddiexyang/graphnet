package client

import (
	"bytes"
	"context"
	"io"
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// lossyPath carries the packets one netstack sends to another after a
// one-way delay, as the data plane would. The first transmission of the
// stream bytes in lost never arrives, as when a Link's queue overflows.
type lossyPath struct {
	from, to *netstack
	delay    time.Duration
	lost     []lostRange
	mu       sync.Mutex
	isn      map[uint16]uint32
	// sent is the end of the stream bytes sent so far: TCP sends new bytes
	// in order, so a packet starting below it is a retransmission.
	sent map[uint16]uint32
}

// lostRange is a range of stream offsets, from the first payload byte.
type lostRange struct{ start, end uint32 }

func (p *lossyPath) run(ctx context.Context) {
	type delayed struct {
		at     time.Time
		packet *stack.PacketBuffer
	}
	queue := make(chan delayed, 1<<16)
	go func() {
		for d := range queue {
			if wait := time.Until(d.at); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
				}
			}
			if ctx.Err() == nil {
				p.to.WriteTCPPacket(d.packet)
			}
			d.packet.DecRef()
		}
	}()
	defer close(queue)
	for {
		packet := p.from.link.ReadContext(ctx)
		if packet == nil {
			return
		}
		if p.drop(packet) {
			packet.DecRef()
			continue
		}
		queue <- delayed{time.Now().Add(p.delay), packet}
	}
}

func (p *lossyPath) drop(packet *stack.PacketBuffer) bool {
	tcp := header.TCP(packet.TransportHeader().Slice())
	if len(tcp) < header.TCPMinimumSize {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	port := tcp.SourcePort()
	if tcp.Flags().Contains(header.TCPFlagSyn) {
		p.isn[port] = tcp.SequenceNumber()
		return false
	}
	isn, ok := p.isn[port]
	if !ok || packet.Data().Size() == 0 {
		return false
	}
	offset := tcp.SequenceNumber() - isn - 1
	if offset < p.sent[port] {
		return false
	}
	p.sent[port] = offset + uint32(packet.Data().Size())
	for _, r := range p.lost {
		if offset >= r.start && offset < r.end {
			return true
		}
	}
	return false
}

// A connection of the embedded client that loses the tail of its window,
// behind a hole the receiver acknowledges around, recovers at the speed of
// its path. Nothing sent after the tail arrives, so only a retransmission
// timeout finds it; gVisor's RACK then marks the tail lost while its pipe
// still counts it in flight, which let the connection send two segments per
// timeout until the tail was repaired.
func TestNetstackRecoversFromTailLoss(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, err := newNetstack(tunnel.Config{Address: netip.MustParsePrefix("10.77.0.1/24"), MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := newNetstack(tunnel.Config{Address: netip.MustParsePrefix("10.77.0.2/24"), MTU: 1400})
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	const delay = 10 * time.Millisecond
	upload := &lossyPath{from: client, to: server, delay: delay, isn: map[uint16]uint32{}, sent: map[uint16]uint32{},
		lost: []lostRange{{1 << 20, 1<<20 + 64<<10}, {1<<20 + 320<<10, math.MaxUint32}}}
	download := &lossyPath{from: server, to: client, delay: delay, isn: map[uint16]uint32{}, sent: map[uint16]uint32{}}
	var paths sync.WaitGroup
	pathCtx, stopPaths := context.WithCancel(ctx)
	paths.Go(func() { upload.run(pathCtx) })
	paths.Go(func() { download.run(pathCtx) })
	defer paths.Wait()
	defer stopPaths()

	target := netip.AddrPortFrom(server.address(), 9000)
	listener, err := gonet.ListenTCP(server.stack, fullAddress(target), server.protocol())
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// The stream ends in the lost tail.
	payload := bytes.Repeat([]byte("tail loss recovery "), 2<<20/19)
	received := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			received <- nil
			return
		}
		defer conn.Close()
		raw, _ := io.ReadAll(conn)
		received <- raw
	}()

	port, release, err := client.allocPort()
	if err != nil {
		t.Fatal(err)
	}
	endpoint, err := client.bindTCP(port, release)
	if err != nil {
		t.Fatal(err)
	}
	dialCtx, stop := context.WithTimeout(ctx, 5*time.Second)
	conn, err := endpoint.connect(dialCtx, target)
	stop()
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	start := time.Now()
	// Healthy recovery takes a few round trips; two segments per timeout
	// would take minutes for the lost tail.
	conn.SetWriteDeadline(start.Add(10 * time.Second))
	if _, err := conn.Write(payload); err != nil {
		t.Fatalf("upload stalled after %s, %d retransmission timeouts: %v", time.Since(start), client.stack.Stats().TCP.Timeouts.Value(), err)
	}
	conn.(*gonet.TCPConn).CloseWrite()
	select {
	case raw := <-received:
		if !bytes.Equal(raw, payload) {
			t.Fatalf("received %d of %d bytes", len(raw), len(payload))
		}
	case <-time.After(10*time.Second - time.Since(start)):
		st := client.stack.Stats().TCP
		t.Fatalf("upload stalled after %s, %d retransmission timeouts, %d retransmits, %d fast, %d sack recoveries", time.Since(start), st.Timeouts.Value(), st.Retransmits.Value(), st.FastRetransmit.Value(), st.SACKRecovery.Value())
	}
	st := client.stack.Stats().TCP
	t.Logf("2 MiB with a lost tail took %s, %d retransmission timeouts", time.Since(start), st.Timeouts.Value())
}

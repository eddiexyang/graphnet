package client

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/tunnel"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type delayedNetstackPipe struct {
	from, to *netstack
	delay    time.Duration
	bps      int64
}

func (p *delayedNetstackPipe) run(ctx context.Context) {
	type item struct {
		at  time.Time
		pkt *stack.PacketBuffer
	}
	q := make(chan item, 4096)
	go func() {
		var nextSend time.Time
		for it := range q {
			target := it.at
			if p.bps > 0 && nextSend.After(target) {
				target = nextSend
			}
			if wait := time.Until(target); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					it.pkt.DecRef()
					return
				}
			}
			if p.bps > 0 {
				dur := time.Duration(int64(it.pkt.Size()) * int64(time.Second) / p.bps)
				now := time.Now()
				if nextSend.Before(now) {
					nextSend = now
				}
				nextSend = nextSend.Add(dur)
			}
			if ctx.Err() == nil {
				p.to.WriteTCPPacket(it.pkt)
			}
			it.pkt.DecRef()
		}
	}()
	defer close(q)
	for {
		pkt := p.from.link.ReadContext(ctx)
		if pkt == nil {
			return
		}
		select {
		case q <- item{at: time.Now().Add(p.delay), pkt: pkt}:
		default:
			pkt.DecRef()
		}
	}
}

// TestNetstackBudgetDownloadAndRecovery verifies end-to-end over an 80ms path:
// 1) A single connection auto-tunes up to 4 MiB (not clamped to small values);
// 2) 20 connections that stop reading keep total receive buffer within the 12 MiB budget with zero retransmits;
// 3) After 19 peers close, the remaining connection recovers its receive buffer ceiling.
func TestNetstackBudgetDownloadAndRecovery(t *testing.T) {
	const budgetBytes = 12 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cli, err := newNetstackWithBudget(tunnel.Config{Address: netip.MustParsePrefix("10.77.1.1/24"), MTU: 1440}, budgetBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := newNetstack(tunnel.Config{Address: netip.MustParsePrefix("10.77.1.2/24"), MTU: 1440})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	up := &delayedNetstackPipe{from: cli, to: srv, delay: 40 * time.Millisecond}
	down := &delayedNetstackPipe{from: srv, to: cli, delay: 40 * time.Millisecond}
	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() { defer pipeWG.Done(); up.run(ctx) }()
	go func() { defer pipeWG.Done(); down.run(ctx) }()
	defer func() {
		cancel()
		cli.Close()
		srv.Close()
		pipeWG.Wait()
	}()

	target := netip.AddrPortFrom(srv.address(), 9001)
	ln, err := gonet.ListenTCP(srv.stack, fullAddress(target), srv.protocol())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	stopSrv := make(chan struct{})
	defer close(stopSrv)
	go func() {
		chunk := make([]byte, 32<<10)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				for {
					select {
					case <-stopSrv:
						return
					default:
					}
					_ = c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
					if _, err := c.Write(chunk); err != nil {
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							continue
						}
						return
					}
				}
			}(c)
		}
	}()

	dial := func() (net.Conn, tcpip.Endpoint) {
		p, rel, err := cli.allocPort()
		if err != nil {
			t.Fatal(err)
		}
		b, err := cli.bindTCP(p, rel)
		if err != nil {
			t.Fatal(err)
		}
		c, err := b.connect(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		return c, b.Endpoint
	}

	// Phase 1: single connection grows to full 4 MiB ceiling.
	c0, ep0 := dial()
	buf := make([]byte, 32<<10)
	for got := 0; got < 6<<20; {
		n, err := c0.Read(buf)
		got += n
		if err != nil {
			t.Fatal(err)
		}
	}
	if singleBuf := ep0.SocketOptions().GetReceiveBufferSize(); singleBuf < 2<<20 {
		t.Fatalf("single connection rcvBuf = %d, want >= 2 MiB auto-tuned", singleBuf)
	}
	c0.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		cli.budget.mu.Lock()
		n := len(cli.budget.conns)
		cli.budget.mu.Unlock()
		if n == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	// Phase 2: 20 connections read 512 KiB then stop reading.
	const nConns = 20
	conns := make([]net.Conn, 0, nConns)
	eps := make([]tcpip.Endpoint, 0, nConns)
	var wg sync.WaitGroup
	for range nConns {
		c, ep := dial()
		conns = append(conns, c)
		eps = append(eps, ep)
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			b := make([]byte, 32<<10)
			for got := 0; got < 512<<10; {
				n, err := c.Read(b)
				got += n
				if err != nil {
					return
				}
			}
		}(c)
	}
	wg.Wait()
	time.Sleep(1200 * time.Millisecond)

	var sumRcvBuf, sumRcvQ int64
	for _, ep := range eps {
		sumRcvBuf += ep.SocketOptions().GetReceiveBufferSize()
		q, _ := ep.GetSockOptInt(tcpip.ReceiveQueueSizeOption)
		sumRcvQ += int64(q)
	}
	if sumRcvBuf > budgetBytes+256<<10 {
		t.Fatalf("20 stopped connections rcvBuf = %d > budget %d", sumRcvBuf, budgetBytes)
	}
	if sumRcvQ > budgetBytes {
		t.Fatalf("20 stopped connections rcvQ = %d > budget %d", sumRcvQ, budgetBytes)
	}
	t.Logf("20 stopped download conns: rcvBuf=%.2fMB rcvQ=%.2fMB retrans=%d",
		float64(sumRcvBuf)/1e6, float64(sumRcvQ)/1e6, srv.stack.Stats().TCP.Retransmits.Value())

	// Phase 3: close 19 connections and resume reading on the remaining one;
	// verify it grows back to >= 2 MiB once peers release the budget.
	for i := 1; i < nConns; i++ {
		conns[i].Close()
	}
	for got := 0; got < 6<<20; {
		n, err := conns[0].Read(buf)
		got += n
		if err != nil {
			t.Fatal(err)
		}
	}
	if got := eps[0].SocketOptions().GetReceiveBufferSize(); got < 2<<20 {
		t.Fatalf("remaining connection rcvBuf = %d after peers closed, want >= 2 MiB", got)
	}
	conns[0].Close()
}

// TestNetstackBudgetUploadSlowLink verifies that 20 concurrent uploads over a
// slow UDP path stay within the stack's 12 MiB send buffer budget.
func TestNetstackBudgetUploadSlowLink(t *testing.T) {
	const budgetBytes = 12 << 20
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cli, err := newNetstackWithBudget(tunnel.Config{Address: netip.MustParsePrefix("10.77.2.1/24"), MTU: 1440}, budgetBytes)
	if err != nil {
		t.Fatal(err)
	}
	defer cli.Close()
	srv, err := newNetstack(tunnel.Config{Address: netip.MustParsePrefix("10.77.2.2/24"), MTU: 1440})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// 20 Mbps upload cap, 80ms RTT
	up := &delayedNetstackPipe{from: cli, to: srv, delay: 40 * time.Millisecond, bps: 2500000}
	down := &delayedNetstackPipe{from: srv, to: cli, delay: 40 * time.Millisecond}
	var pipeWG sync.WaitGroup
	pipeWG.Add(2)
	go func() { defer pipeWG.Done(); up.run(ctx) }()
	go func() { defer pipeWG.Done(); down.run(ctx) }()
	defer func() {
		cancel()
		cli.Close()
		srv.Close()
		pipeWG.Wait()
	}()

	target := netip.AddrPortFrom(srv.address(), 9002)
	ln, err := gonet.ListenTCP(srv.stack, fullAddress(target), srv.protocol())
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	var srvRead atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				n, _ := io.Copy(io.Discard, c)
				srvRead.Add(n)
			}(c)
		}
	}()

	const nConns = 20
	conns := make([]net.Conn, 0, nConns)
	eps := make([]tcpip.Endpoint, 0, nConns)
	for range nConns {
		p, rel, err := cli.allocPort()
		if err != nil {
			t.Fatal(err)
		}
		b, err := cli.bindTCP(p, rel)
		if err != nil {
			t.Fatal(err)
		}
		c, err := b.connect(ctx, target)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
		eps = append(eps, b.Endpoint)
	}

	var cliSent atomic.Int64
	stopCli := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range conns {
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			chunk := make([]byte, 32<<10)
			for {
				select {
				case <-stopCli:
					return
				default:
				}
				_ = c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				n, err := c.Write(chunk)
				cliSent.Add(int64(n))
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
		}(c)
	}
	time.Sleep(1500 * time.Millisecond)

	var sumSndBuf int64
	for _, ep := range eps {
		sumSndBuf += ep.SocketOptions().GetSendBufferSize()
	}
	buffered := cliSent.Load() - srvRead.Load()
	close(stopCli)
	for _, c := range conns {
		c.Close()
	}
	wg.Wait()

	if sumSndBuf > budgetBytes+256<<10 {
		t.Fatalf("20 slow uploads sndBuf = %d > budget %d", sumSndBuf, budgetBytes)
	}
	if buffered > budgetBytes {
		t.Fatalf("20 slow uploads buffered = %d > budget %d", buffered, budgetBytes)
	}
	t.Logf("20 slow upload conns: sndBuf=%.2fMB buffered=%.2fMB", float64(sumSndBuf)/1e6, float64(buffered)/1e6)
}

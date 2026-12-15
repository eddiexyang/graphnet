package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/packetbuf"
	"github.com/eddiexyang/graphnet/internal/streamproxy"
	"github.com/eddiexyang/graphnet/internal/wire"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type delayTCPProxy struct {
	ln       net.Listener
	delay    time.Duration
	jitterMu sync.Mutex
	extra    time.Duration
	mu       sync.Mutex
	conns    []net.Conn
}

func newDelayTCPProxy(t *testing.T, target string, oneWay time.Duration) *delayTCPProxy {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &delayTCPProxy{ln: ln, delay: oneWay}
	t.Cleanup(func() {
		ln.Close()
		p.mu.Lock()
		for _, c := range p.conns {
			c.Close()
		}
		p.mu.Unlock()
	})
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			out, err := net.Dial("tcp4", target)
			if err != nil {
				in.Close()
				continue
			}
			p.mu.Lock()
			p.conns = append(p.conns, in, out)
			p.mu.Unlock()
			go p.pipe(out, in)
			go p.pipe(in, out)
		}
	}()
	return p
}

func (p *delayTCPProxy) setExtraDelay(d time.Duration) {
	p.jitterMu.Lock()
	p.extra = d
	p.jitterMu.Unlock()
}

func (p *delayTCPProxy) pipe(dst, src net.Conn) {
	type chunk struct {
		at   time.Time
		data []byte
	}
	q := make(chan chunk, 4096)
	go func() {
		defer dst.Close()
		for c := range q {
			if w := time.Until(c.at); w > 0 {
				time.Sleep(w)
			}
			if _, err := dst.Write(c.data); err != nil {
				return
			}
		}
	}()
	defer close(q)
	buf := make([]byte, 128<<10)
	for {
		n, err := src.Read(buf)
		if n > 0 {
			p.jitterMu.Lock()
			d := p.delay + p.extra
			p.jitterMu.Unlock()
			cp := append([]byte(nil), buf[:n]...)
			q <- chunk{at: time.Now().Add(d), data: cp}
		}
		if err != nil {
			return
		}
	}
}

func (p *delayTCPProxy) addr() string { return p.ln.Addr().String() }

// TestE2EKeepMultiStreamScalesBeyondSingleSocket proves multiple concurrent
// sessions over an 80ms TCP Link scale retained bytes and throughput beyond a
// single socket's tcp_wmem cap.
func TestE2EKeepMultiStreamScalesBeyondSingleSocket(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9201}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvStop := make(chan struct{})
	defer close(srvStop)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				// Drain 512 KiB so mux opens the stream's window, then pause reading
				// so Keep retains in-flight bytes regardless of Link SO_RCVBUF size.
				_, _ = io.ReadFull(c, make([]byte, 512<<10))
				<-srvStop
			}(c)
		}
	}()

	var totalBytes atomic.Int64
	var peakRetained atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	startWave := func(n int) {
		for range n {
			c, err := devices[0].dialTCP(context.Background(), tcpip.AddrFrom4(address.As4()), 9201, ipv4.ProtocolNumber)
			if err != nil {
				t.Fatal(err)
			}
			wg.Add(1)
			go func(c net.Conn) {
				defer wg.Done()
				defer c.Close()
				buf := make([]byte, 64<<10)
				for {
					select {
					case <-stop:
						return
					default:
					}
					_ = c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
					n, err := c.Write(buf)
					totalBytes.Add(int64(n))
					if err != nil {
						if ne, ok := err.(net.Error); ok && ne.Timeout() {
							continue
						}
						return
					}
				}
			}(c)
		}
	}
	sample := func(d time.Duration) bool {
		end := time.Now().Add(d)
		for time.Now().Before(end) {
			if r := agents[0].Counters()["session_retained_bytes"]; r > peakRetained.Load() {
				peakRetained.Store(r)
			}
			if peakRetained.Load() > hop.SendBuffer() {
				return true
			}
			time.Sleep(20 * time.Millisecond)
		}
		return peakRetained.Load() > hop.SendBuffer()
	}
	start := time.Now()
	// Launch up to 6 muxIdle-staggered waves so even a 1 MiB single-Link
	// SO_RCVBUF on 2-core CI accumulates retained bytes past single-socket SendBuffer.
	for range 6 {
		startWave(2)
		if sample(1300 * time.Millisecond) {
			break
		}
	}
	elapsed := time.Since(start)
	close(stop)
	wg.Wait()
	mbps := float64(totalBytes.Load()) * 8 / elapsed.Seconds() / 1e6
	t.Logf("E2E_KEEP_4STREAMS_80MS mbps=%.1f peak_retained=%.2fMB single_socket=%.2fMB",
		mbps, float64(peakRetained.Load())/1e6, float64(hop.SendBuffer())/1e6)
	if runtime.GOOS == "linux" && hop.BudgetLimit() > hop.SendBuffer() && peakRetained.Load() <= hop.SendBuffer() {
		t.Fatalf("peak_retained %d did not exceed single-socket tcp_wmem %d across 4 streams", peakRetained.Load(), hop.SendBuffer())
	}
}

// TestE2EKeepFairnessWithIdleAndStalled proves 25 idle connections plus 2
// stalled bulk connections do not starve a new interactive SSH-like connection.
func TestE2EKeepFairnessWithIdleAndStalled(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	agents[0].sessions.counters.SetRetainedLimit(1 << 20)
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9202}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	blockStalled := make(chan struct{})
	defer close(blockStalled)
	var accepted atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			idx := accepted.Add(1)
			go func(c net.Conn, idx int32) {
				defer c.Close()
				if idx <= 2 {
					// First 2 connections stop reading to fill Keep budget.
					<-blockStalled
					return
				}
				_, _ = io.Copy(c, c)
			}(c, idx)
		}
	}()

	var closers []net.Conn
	defer func() {
		for _, c := range closers {
			c.Close()
		}
	}()
	// 2 stalled bulk senders
	stopBulk := make(chan struct{})
	defer close(stopBulk)
	for range 2 {
		c, err := devices[0].dialTCP(context.Background(), tcpip.AddrFrom4(address.As4()), 9202, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		closers = append(closers, c)
		go func(c net.Conn) {
			chunk := make([]byte, 32<<10)
			for {
				select {
				case <-stopBulk:
					return
				default:
				}
				_ = c.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
				_, _ = c.Write(chunk)
			}
		}(c)
	}
	// 25 completely idle connections
	for range 25 {
		c, err := devices[0].dialTCP(context.Background(), tcpip.AddrFrom4(address.As4()), 9202, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		closers = append(closers, c)
	}
	time.Sleep(400 * time.Millisecond)

	// New interactive connection must complete 10 round-trips promptly.
	sshConn, err := devices[0].dialTCP(context.Background(), tcpip.AddrFrom4(address.As4()), 9202, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer sshConn.Close()
	_ = sshConn.SetDeadline(time.Now().Add(3 * time.Second))
	msg := make([]byte, 4096)
	reply := make([]byte, len(msg))
	start := time.Now()
	for range 10 {
		if _, err := sshConn.Write(msg); err != nil {
			t.Fatalf("interactive write starved: %v", err)
		}
		if _, err := io.ReadFull(sshConn, reply); err != nil {
			t.Fatalf("interactive read starved: %v", err)
		}
	}
	t.Logf("E2E_KEEP_FAIRNESS 10x4KB round-trips took %s (retained=%d)", time.Since(start), agents[0].Counters()["session_retained_bytes"])
}

// TestE2ESmallPacketDirectAck verifies interactive small frames are
// acknowledged immediately instead of waiting for the 250ms maintenance tick.
func TestE2ESmallPacketDirectAck(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9203}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	c, err := devices[0].dialTCP(context.Background(), tcpip.AddrFrom4(address.As4()), 9203, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var totalDrain time.Duration
	const rounds = 8
	msg := []byte("ssh-keystroke-01")
	reply := make([]byte, len(msg))
	for range rounds {
		for agents[0].Counters()["session_retained_bytes"] != 0 {
			time.Sleep(time.Millisecond)
		}
		t0 := time.Now()
		if _, err := c.Write(msg); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, reply); err != nil {
			t.Fatal(err)
		}
		for agents[0].Counters()["session_retained_bytes"] != 0 {
			if time.Since(t0) > time.Second {
				t.Fatal("retained bytes never drained")
			}
			time.Sleep(time.Millisecond)
		}
		totalDrain += time.Since(t0)
		time.Sleep(30 * time.Millisecond)
	}
	avg := totalDrain / rounds
	t.Logf("E2E_SMALL_ACK_DRAIN avg_ms=%.1f", float64(avg.Microseconds())/1000.0)
	if avg > 50*time.Millisecond {
		t.Fatalf("small-packet ACK drain avg = %s, want < 50ms", avg)
	}
}

// TestE2ETransientStallNoFalseReset proves a 1.3s transient TCP Link pause
// (below Link failover timeout) does not spuriously reset or rebuild sessions.
func TestE2ETransientStallNoFalseReset(t *testing.T) {
	var proxy *pausingProxy
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Networks[0].FailoverTime = 6000
		target := strings.TrimPrefix(s.Agents[1].Endpoints[0].URL, "tcp://")
		proxy = newPausingProxy(t, target)
		s.Agents[1].Endpoints[0].URL = "tcp://" + proxy.port()
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9204}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.Copy(c, c)
	}()
	c, err := devices[0].dialTCP(context.Background(), tcpip.AddrFrom4(address.As4()), 9204, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(c, make([]byte, 5)); err != nil {
		t.Fatal(err)
	}
	rebuildsBefore := agents[0].Counters()["session_rebuilds"]
	hopFailBefore := agents[0].Counters()["session_hop_failures"]
	proxy.paused.Store(true)
	if _, err := c.Write([]byte("during-1.3s-rto")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1300 * time.Millisecond)
	proxy.paused.Store(false)
	if _, err := io.ReadFull(c, make([]byte, 15)); err != nil {
		t.Fatal(err)
	}
	rebuilds := agents[0].Counters()["session_rebuilds"] - rebuildsBefore
	hopFails := agents[0].Counters()["session_hop_failures"] - hopFailBefore
	t.Logf("E2E_TRANSIENT_1300MS rebuilds=%d hop_failures=%d", rebuilds, hopFails)
	if rebuilds != 0 || hopFails != 0 {
		t.Fatalf("transient 1.3s TCP pause triggered false reset: rebuilds=%d hop_failures=%d", rebuilds, hopFails)
	}
}

// TestE2EAcceptedTCPLinkHeartbeatMargin verifies an accepted TCP Link absorbs
// a brief jitter spike spanning one heartbeat confirmation cycle without
// flapping unhealthy/recovered.
func TestE2EAcceptedTCPLinkHeartbeatMargin(t *testing.T) {
	var proxy *pausingProxy
	agents, _, _ := graphAgents(t, model.TCP, streamOptions{}, 2, 1, func(s *model.State) {
		// FailoverTime=3000ms -> timeout=1500ms, heartbeat=500ms; acceptor gets +500ms (2000ms).
		s.Networks[0].FailoverTime = 3000
		target := strings.TrimPrefix(s.Agents[1].Endpoints[0].URL, "tcp://")
		proxy = newPausingProxy(t, target)
		s.Agents[1].Endpoints[0].URL = "tcp://" + proxy.port()
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	// Wait for initial link up and steady heartbeats.
	time.Sleep(600 * time.Millisecond)
	beforeSeq := uint64(0)
	for _, ev := range agents[1].Events(0) {
		beforeSeq = max(beforeSeq, ev.Seq)
	}
	// Pause for 1400ms: exceeds bare 1500ms timeout on typical heartbeat phase
	// (1400ms + ~250ms elapsed = 1650ms > 1500ms), while staying strictly below
	// the acceptor's 2000ms (+1 heartbeat) margin even at worst phase (1900ms).
	proxy.paused.Store(true)
	time.Sleep(1400 * time.Millisecond)
	proxy.paused.Store(false)
	time.Sleep(1200 * time.Millisecond)

	held := 0
	for _, ev := range agents[1].Events(beforeSeq) {
		if ev.Kind == model.EventLinkHeld || ev.Kind == model.EventLinkDown {
			held++
		}
	}
	t.Logf("E2E_ACCEPTED_LINK_JITTER held_or_down_events=%d", held)
	if held != 0 {
		t.Fatalf("accepted TCP Link flapped %d times during single-heartbeat jitter", held)
	}
}

type e2ePipeConn struct{ net.Conn }

func (p e2ePipeConn) CloseWrite() error { return nil }

// TestE2EAccessForwarderUsesConfiguredReceiveBuffer verifies streamproxy's
// gVisor forwarder honors the configured 256 KiB default receive buffer rather
// than falling back to gVisor's 1 MiB default.
func TestE2EAccessForwarderUsesConfiguredReceiveBuffer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	appEp := channel.New(1024, 1500, "")
	app := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	defer app.Close()
	const appSend = 64 << 10
	_ = app.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{Min: appSend, Default: appSend, Max: appSend})
	_ = app.CreateNIC(1, appEp)
	_ = app.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddrFrom4([4]byte{198, 18, 0, 2}).WithPrefix()}, stack.AddressProperties{})
	app.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})

	blockCh := make(chan struct{})
	defer close(blockCh)
	eng, err := streamproxy.NewEngine(ctx, 1500, func(raw []byte) error {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
		p.NetworkProtocolNumber = ipv4.ProtocolNumber
		appEp.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
		return nil
	}, func(ctx context.Context, from, to netip.AddrPort) (streamproxy.Conn, error) {
		a, b := net.Pipe()
		go func() {
			<-blockCh
			b.Close()
		}()
		return e2ePipeConn{a}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer eng.Close()
	go func() {
		for {
			p := appEp.ReadContext(ctx)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			eng.Inject(v.AsSlice())
			v.Release()
		}
	}()

	conn, err := gonet.DialContextTCP(ctx, app, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{203, 0, 113, 9}), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sent := 0
	chunk := make([]byte, 16<<10)
	for {
		_ = conn.SetWriteDeadline(time.Now().Add(400 * time.Millisecond))
		n, err := conn.Write(chunk)
		sent += n
		if err != nil {
			break
		}
	}
	const wantMax = (256 << 10) + appSend + 4096
	t.Logf("E2E_ACCESS_FORWARDER unread_sent=%d (appSend=%d, access_buf_effective=%d)", sent, appSend, sent-appSend)
	if sent > wantMax {
		t.Fatalf("unread access connection took %d bytes, want <= %d (256 KiB + appSend)", sent, wantMax)
	}
}

// bdpWindowConn wraps a real *net.TCPConn behind a userspace delayTCPProxy so
// ReceiveWindow reflects at least the 80ms BDP window that Linux auto-tunes on
// a true 80ms link (a userspace proxy hides RTT from the 0ms loopback leg).
type bdpWindowConn struct {
	net.Conn
	minWin int
}

func (c bdpWindowConn) ReceiveWindow() (int, bool) {
	win, ok := carrier.TCPReceiveWindow(c.Conn)
	if !ok || win < c.minWin {
		return c.minWin, true
	}
	return win, true
}

// TestE2ESharedPunchedCreditScalesWithRCVBUF proves a shared hole-punched TCP
// NoiseChannel scales its credit window with the kernel SO_RCVBUF instead of
// staying capped at 256 KiB / RTT.
func TestE2ESharedPunchedCreditScalesWithRCVBUF(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_RCVBUF dynamic credit scaling is Linux-specific")
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	proxy := newDelayTCPProxy(t, ln.Addr().String(), 40*time.Millisecond)

	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	pubA := privA.Public().(ed25519.PublicKey)

	acceptDone := make(chan *link.NoiseChannel, 1)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			return
		}
		st := carrier.NewStream(bdpWindowConn{Conn: raw, minWin: 4 << 20}, true)
		sl, err := st.Accept(context.Background())
		if err != nil {
			return
		}
		var rf noise.ReplayFilter
		ch, err := link.AcceptChannel(context.Background(), sl, noise.TCP, privB, &rf, func(noise.Initiation) (ed25519.PublicKey, error) {
			return pubA, nil
		})
		if err != nil {
			return
		}
		acceptDone <- ch
	}()

	rawA, err := net.Dial("tcp4", proxy.addr())
	if err != nil {
		t.Fatal(err)
	}
	stA := carrier.NewStream(rawA, true)
	slA, err := stA.Open(link.StreamIndex(pubA, pubB))
	if err != nil {
		t.Fatal(err)
	}
	chA, err := link.DialChannel(context.Background(), slA, link.DialConfig{
		Identity: privA, Peer: pubB, Suite: noise.AES128GCM, KEX: noise.X25519, Carrier: noise.TCP,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer chA.Close()
	chB := <-acceptDone
	defer chB.Close()

	var rxBytes atomic.Int64
	stop := make(chan struct{})
	var rxWG sync.WaitGroup
	rxWG.Add(2)
	go func() {
		defer rxWG.Done()
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-stop; cancel() }()
		for {
			bufs, err := chA.ReceiveOwnedBatch(ctx)
			if err != nil {
				return
			}
			packetbuf.ReleaseAll(bufs)
		}
	}()
	go func() {
		defer rxWG.Done()
		ctx, cancel := context.WithCancel(context.Background())
		go func() { <-stop; cancel() }()
		for {
			bufs, err := chB.ReceiveOwnedBatch(ctx)
			if err != nil {
				return
			}
			for _, b := range bufs {
				rxBytes.Add(int64(len(b.Data)))
			}
			packetbuf.ReleaseAll(bufs)
		}
	}()

	payload := make([]byte, 8<<10)
	payload[0] = 0x0C // MsgStream (credit-counted)
	batch := [][]byte{payload, payload, payload, payload}
	// Warm up 1s so Linux TCP SO_RCVBUF auto-tuning ramps before measuring steady throughput.
	warmEnd := time.Now().Add(time.Second)
	for time.Now().Before(warmEnd) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := chA.SendBatch(ctx, batch)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	rxBytes.Store(0)
	start := time.Now()
	const dur = 3 * time.Second
	for time.Since(start) < dur {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := chA.SendBatch(ctx, batch)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	close(stop)
	chA.Close()
	chB.Close()
	rxWG.Wait()
	mbps := float64(rxBytes.Load()) * 8 / elapsed.Seconds() / 1e6
	t.Logf("E2E_SHARED_CREDIT_80MS mbps=%.1f rx_mb=%.1f", mbps, float64(rxBytes.Load())/1e6)
	if mbps < 40 {
		t.Fatalf("shared punched TCP credit throughput = %.1f Mbps, want >= 40 Mbps (old 256 KiB cap was ~13 Mbps)", mbps)
	}
}

// TestE2ESharedPunchedMultiLinkCreditAndNoOverrun verifies multiple Links
// sharing one hole-punched TCP connection split the dynamic credit window
// fairly without triggering queue overrun disconnects.
func TestE2ESharedPunchedMultiLinkCreditAndNoOverrun(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("SO_RCVBUF dynamic credit scaling is Linux-specific")
	}
	const nLinks = 3
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	proxy := newDelayTCPProxy(t, ln.Addr().String(), 40*time.Millisecond)

	_, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	pubA := privA.Public().(ed25519.PublicKey)

	accepted := make(chan *link.NoiseChannel, nLinks)
	acceptErr := make(chan error, nLinks)
	go func() {
		raw, err := ln.Accept()
		if err != nil {
			acceptErr <- err
			return
		}
		st := carrier.NewStream(bdpWindowConn{Conn: raw, minWin: 6 << 20}, true)
		var rf noise.ReplayFilter
		for range nLinks {
			sl, err := st.Accept(context.Background())
			if err != nil {
				acceptErr <- err
				return
			}
			go func(sl *carrier.StreamLink) {
				ch, err := link.AcceptChannel(context.Background(), sl, noise.TCP, privB, &rf, func(noise.Initiation) (ed25519.PublicKey, error) {
					return pubA, nil
				})
				if err != nil {
					acceptErr <- err
					return
				}
				accepted <- ch
			}(sl)
		}
	}()

	rawA, err := net.Dial("tcp4", proxy.addr())
	if err != nil {
		t.Fatal(err)
	}
	stA := carrier.NewStream(rawA, true)
	chAs := make([]*link.NoiseChannel, nLinks)
	chBs := make([]*link.NoiseChannel, nLinks)
	for i := range nLinks {
		slA, err := stA.Open(link.StreamIndex(pubA, pubB))
		if err != nil {
			t.Fatal(err)
		}
		chA, err := link.DialChannel(context.Background(), slA, link.DialConfig{
			Identity: privA, Peer: pubB, Suite: noise.AES128GCM, KEX: noise.X25519, Carrier: noise.TCP,
		})
		if err != nil {
			t.Fatal(err)
		}
		chAs[i] = chA
		defer chA.Close()
	}
	for i := range nLinks {
		select {
		case ch := <-accepted:
			chBs[i] = ch
			defer ch.Close()
		case err := <-acceptErr:
			t.Fatalf("accept shared link: %v", err)
		case <-time.After(5 * time.Second):
			t.Fatal("timed out accepting shared links")
		}
	}

	var rxPerLink [nLinks]atomic.Int64
	var rxErrs atomic.Int32
	stop := make(chan struct{})
	var rxWG sync.WaitGroup
	for i := range nLinks {
		idx := i
		rxWG.Add(2)
		go func() {
			defer rxWG.Done()
			ctx, cancel := context.WithCancel(context.Background())
			go func() { <-stop; cancel() }()
			for {
				bufs, err := chAs[idx].ReceiveOwnedBatch(ctx)
				if err != nil {
					return
				}
				packetbuf.ReleaseAll(bufs)
			}
		}()
		go func() {
			defer rxWG.Done()
			ctx, cancel := context.WithCancel(context.Background())
			go func() { <-stop; cancel() }()
			for {
				bufs, err := chBs[idx].ReceiveOwnedBatch(ctx)
				if err != nil {
					select {
					case <-stop:
					default:
						rxErrs.Add(1)
					}
					return
				}
				for _, b := range bufs {
					rxPerLink[idx].Add(int64(len(b.Data)))
				}
				packetbuf.ReleaseAll(bufs)
			}
		}()
	}

	// Warm up 1s so Linux SO_RCVBUF auto-tuning ramps on 2-core CI runners before measuring.
	const warmDur = time.Second
	const dur = 3 * time.Second
	warmStart := time.Now()
	var measureStart atomic.Int64
	var txErrs atomic.Int32
	var txWG sync.WaitGroup
	for i := range nLinks {
		idx := i
		txWG.Add(1)
		go func() {
			defer txWG.Done()
			payload := make([]byte, 8<<10)
			payload[0] = 0x0C // MsgStream (credit-counted)
			batch := [][]byte{payload, payload, payload, payload}
			for {
				if ms := measureStart.Load(); ms > 0 && time.Since(time.Unix(0, ms)) >= dur {
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				err := chAs[idx].SendBatch(ctx, batch)
				cancel()
				if err != nil {
					txErrs.Add(1)
					return
				}
			}
		}()
	}
	time.Sleep(warmDur - time.Since(warmStart))
	for i := range nLinks {
		rxPerLink[i].Store(0)
	}
	start := time.Now()
	measureStart.Store(start.UnixNano())
	txWG.Wait()
	elapsed := time.Since(start)
	close(stop)
	for i := range nLinks {
		chAs[i].Close()
		chBs[i].Close()
	}
	rxWG.Wait()

	var total int64
	var minLink, maxLink int64
	for i := range nLinks {
		v := rxPerLink[i].Load()
		total += v
		if i == 0 || v < minLink {
			minLink = v
		}
		if v > maxLink {
			maxLink = v
		}
	}
	mbps := float64(total) * 8 / elapsed.Seconds() / 1e6
	t.Logf("E2E_SHARED_MULTILINK_3 total_mbps=%.1f min_mb=%.1f max_mb=%.1f tx_errs=%d rx_errs=%d",
		mbps, float64(minLink)/1e6, float64(maxLink)/1e6, txErrs.Load(), rxErrs.Load())
	if txErrs.Load() != 0 || rxErrs.Load() != 0 {
		t.Fatalf("shared multi-link had unexpected errors/overruns: tx_errs=%d rx_errs=%d", txErrs.Load(), rxErrs.Load())
	}
	if mbps < 50 {
		t.Fatalf("shared 3-link aggregate throughput = %.1f Mbps, want >= 50 Mbps", mbps)
	}
	if minLink < 1<<20 {
		t.Fatalf("a shared link was starved: minLink=%d bytes, maxLink=%d bytes", minLink, maxLink)
	}
}

// TestE2EMuxFullFrameConsumeImmediateAck verifies that draining full
// wire.MuxMaxData frames to s.recvBytes==0 (with zero reverse-direction data
// piggybacking) triggers an immediate ACK rather than waiting for the 250ms
// maintain tick.
func TestE2EMuxFullFrameConsumeImmediateAck(t *testing.T) {
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9210}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Exact multiple of wire.MuxMaxData (2 full frames = 18128 B < 256 KiB ack threshold)
	// with NO reverse data so no piggybacked ACK can mask a missing consume ACK.
	const burstSize = 2 * wire.MuxMaxData
	fullBurst := make([]byte, burstSize)
	for i := range fullBurst {
		fullBurst[i] = byte(i)
	}

	roundReady := make(chan struct{}, 1)
	roundConsumed := make(chan struct{}, 1)
	srvDone := make(chan struct{})
	go func() {
		defer close(srvDone)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, burstSize)
		for range 6 {
			<-roundReady
			if _, err := io.ReadFull(c, buf); err != nil {
				return
			}
			roundConsumed <- struct{}{}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9210, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	var totalDrain time.Duration
	for i := range 6 {
		if _, err := c.Write(fullBurst); err != nil {
			t.Fatalf("round %d write: %v", i, err)
		}
		// Let both full frames arrive at receiver's s.recv before draining.
		time.Sleep(30 * time.Millisecond)
		roundReady <- struct{}{}
		<-roundConsumed
		t0 := time.Now()
		waitFor(t, 2*time.Second, "full-frame retained drain", func() bool {
			return agents[0].Counters()["session_retained_bytes"] == 0
		})
		totalDrain += time.Since(t0)
		// Stagger rounds so they do not lockstep with the 250ms maintain ticker.
		time.Sleep(40 * time.Millisecond)
	}
	<-srvDone
	avg := totalDrain / 6
	t.Logf("E2E_FULL_FRAME_CONSUME_ACK avg_ms=%.1f", float64(avg)/float64(time.Millisecond))
	if avg > 50*time.Millisecond {
		t.Fatalf("full-frame consume ACK drain avg = %v, expected immediate ACK (< 50ms, old 250ms tick)", avg)
	}
}

// TestE2EKeepCeilingEqualShareAndMemLimit verifies hop.Keep enforces a hard
// ceiling Cap when active*SendBuffer > Cap, shares Cap fairly across active
// streams, and is not degraded by idle connections.
func TestE2EKeepCeilingEqualShareAndMemLimit(t *testing.T) {
	const capBytes = 2 << 20
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	agents[0].sessions.counters.SetRetainedLimit(capBytes)
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9211}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Server accepts connections; first 4 stay idle, next 8 pace reads at ~1 MB/s each
	// so sender Keeps fill and compete under the 2 MiB hard ceiling.
	var accepted atomic.Int32
	srvStop := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			idx := accepted.Add(1)
			go func(c net.Conn, idx int32) {
				defer c.Close()
				if idx <= 4 {
					<-srvStop
					return
				}
				buf := make([]byte, 32<<10)
				for {
					select {
					case <-srvStop:
						return
					default:
					}
					n, err := c.Read(buf)
					if err != nil {
						return
					}
					if n > 0 {
						time.Sleep(8 * time.Millisecond)
					}
				}
			}(c, idx)
		}
	}()
	defer close(srvStop)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Open 4 idle connections (exchange 1 byte to establish sessions, then stay idle).
	idle := make([]net.Conn, 4)
	for i := range idle {
		c, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9211, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		idle[i] = c
		defer c.Close()
	}

	const nActive = 8
	active := make([]net.Conn, nActive)
	for i := range active {
		c, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9211, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		active[i] = c
		defer c.Close()
	}

	var sent [nActive]atomic.Int64
	var peakRetained atomic.Uint64
	done := make(chan struct{})
	go func() {
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-done:
				return
			case <-tick.C:
				r := agents[0].Counters()["session_retained_bytes"]
				for cur := peakRetained.Load(); r > cur && !peakRetained.CompareAndSwap(cur, r); cur = peakRetained.Load() {
				}
			}
		}
	}()

	var wg sync.WaitGroup
	for i := range nActive {
		idx := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			chunk := make([]byte, 32<<10)
			for {
				select {
				case <-done:
					return
				default:
				}
				_ = active[idx].SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
				n, err := active[idx].Write(chunk)
				sent[idx].Add(int64(n))
				if err != nil {
					if ne, ok := err.(net.Error); ok && ne.Timeout() {
						continue
					}
					return
				}
			}
		}()
	}
	time.Sleep(2 * time.Second)
	close(done)
	for _, c := range active {
		c.Close()
	}
	wg.Wait()

	var minSent, maxSent, sumSent int64
	for i := range nActive {
		v := sent[i].Load()
		sumSent += v
		if i == 0 || v < minSent {
			minSent = v
		}
		if v > maxSent {
			maxSent = v
		}
	}
	peak := peakRetained.Load()
	t.Logf("E2E_KEEP_CEILING cap=%.2fMB peak_retained=%.2fMB min_stream=%.2fMB max_stream=%.2fMB sum=%.2fMB",
		float64(capBytes)/(1<<20), float64(peak)/(1<<20), float64(minSent)/(1<<20), float64(maxSent)/(1<<20), float64(sumSent)/(1<<20))
	// Allow one chunk headroom per active stream above hard Cap.
	if peak > uint64(capBytes+nActive*(64<<10)) {
		t.Fatalf("peak retained = %d exceeds ceiling %d + headroom", peak, capBytes)
	}
	if minSent < 1<<20 {
		t.Fatalf("active stream starved under ceiling: min=%.2fMB max=%.2fMB", float64(minSent)/(1<<20), float64(maxSent)/(1<<20))
	}
}

// TestE2EMuxDefaultModeHostCapDeduction verifies default-mode splitLocked
// bounds new credit against hop.BudgetLimit() when stalled streams accumulate
// under a configured GOMEMLIMIT, while keeping new interactive streams alive.
func TestE2EMuxDefaultModeHostCapDeduction(t *testing.T) {
	prevLimit := debug.SetMemoryLimit(8 << 20)
	defer debug.SetMemoryLimit(prevLimit)

	if got := hop.BudgetLimit(); got > 8<<20 {
		t.Fatalf("hop.BudgetLimit() = %d, expected <= 8 MiB under GOMEMLIMIT=8MiB", got)
	}

	// Default mode (StreamReceiveWindow == 0).
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9212}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvStop := make(chan struct{})
	defer close(srvStop)
	var srvIdx atomic.Int32
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			id := srvIdx.Add(1)
			go func(c net.Conn, id int32) {
				defer c.Close()
				if id <= 4 {
					// Read 256 KiB so mux opens full window, then stall reading.
					_, _ = io.ReadFull(c, make([]byte, 256<<10))
					<-srvStop
					return
				}
				// Interactive stream: echo 32 KiB.
				buf := make([]byte, 32<<10)
				if _, err := io.ReadFull(c, buf); err == nil {
					_, _ = c.Write(buf)
				}
			}(c, id)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	stalled := make([]net.Conn, 4)
	for i := range stalled {
		c, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9212, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		stalled[i] = c
		defer c.Close()
		go func(c net.Conn) {
			chunk := make([]byte, 64<<10)
			for {
				select {
				case <-srvStop:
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

	// Wait > muxIdle (1s) so stalled streams are accounted into m.stalled / stalledBytes.
	time.Sleep(1500 * time.Millisecond)

	retained := agents[0].Counters()["session_retained_bytes"]
	// Verify a new interactive stream still completes promptly without deadlock.
	probe, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9212, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer probe.Close()
	payload := make([]byte, 32<<10)
	for i := range payload {
		payload[i] = byte(i)
	}
	t0 := time.Now()
	if _, err := probe.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(probe, got); err != nil {
		t.Fatalf("interactive stream failed under default-mode hostCap pressure: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("interactive payload mismatch")
	}
	t.Logf("E2E_DEFAULT_HOSTCAP retained=%.2fMB budget_limit=%.2fMB probe_ms=%.1f",
		float64(retained)/(1<<20), float64(hop.BudgetLimit())/(1<<20), float64(time.Since(t0))/float64(time.Millisecond))
	if retained > hop.BudgetLimit()+(2<<20) {
		t.Fatalf("retained = %d exceeded host BudgetLimit %d + headroom", retained, hop.BudgetLimit())
	}
}

// TestE2ERebuildAttemptTimeout3s verifies resumable.End abandons a blackholed
// rebuild handshake after rebuildAttemptTimeout (3s) instead of waiting 10s
// ConnectTimeout, and resumes the real DataPlane session on attempt 2.
func TestE2ERebuildAttemptTimeout3s(t *testing.T) {
	// Real TCP listener that accepts and blackholes handshake bytes (never replies).
	blackholeLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer blackholeLn.Close()
	var bhMu sync.Mutex
	var bhConns []net.Conn
	t.Cleanup(func() {
		bhMu.Lock()
		for _, c := range bhConns {
			c.Close()
		}
		bhMu.Unlock()
	})
	go func() {
		for {
			c, err := blackholeLn.Accept()
			if err != nil {
				return
			}
			bhMu.Lock()
			bhConns = append(bhConns, c)
			bhMu.Unlock()
		}
	}()

	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1)
	dstAddr := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(dstAddr.As4()), Port: 9215}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	req, err := tcpRequest(
		agents[0].state.Load().router,
		state.Networks[0].ID,
		netip.AddrPortFrom(state.Networks[0].Nodes[0].Address, 42150),
		netip.AddrPortFrom(dstAddr, 9215),
		64,
		0,
	)
	if err != nil {
		t.Fatal(err)
	}
	req.Conn = streamproxy.NewSessionID()
	waitFor(t, 5*time.Second, "tcp route ready", func() bool {
		_, _, err := agents[0].state.Load().router.TCPRoute(tcpConn(req), "")
		return err == nil
	})

	var firstHop hop.Hop
	var rebuildAttempts atomic.Int32
	var attempt1Dur atomic.Int64
	end, err := streamproxy.StartIngress(context.Background(), func(ctx context.Context, gen uint32, down, up uint64) (hop.Hop, uint64, error) {
		if gen > 0 {
			n := rebuildAttempts.Add(1)
			if n == 1 {
				t0 := time.Now()
				c, err := net.Dial("tcp4", blackholeLn.Addr().String())
				if err != nil {
					return nil, 0, err
				}
				defer c.Close()
				go func() { <-ctx.Done(); c.Close() }()
				var b [1]byte
				_, _ = c.Read(b[:])
				attempt1Dur.Store(int64(time.Since(t0)))
				return nil, 0, ctx.Err()
			}
		}
		chain := req
		chain.Gen, chain.Down, chain.Up, chain.At = gen, down, up, gen > 0
		h, _, at, err := agents[0].openChain(ctx, chain, "", nil)
		if err == nil && gen == 0 {
			firstHop = h
		}
		return h, at, err
	}, &agents[0].sessions.counters)
	if err != nil {
		t.Fatal(err)
	}
	defer end.Abort()

	// Verify initial echo works over the real DataPlane mux stream.
	if _, err := end.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	var rep [5]byte
	if _, err := io.ReadFull(end, rep[:]); err != nil {
		t.Fatal(err)
	}
	if string(rep[:]) != "hello" {
		t.Fatalf("got %q, want hello", string(rep[:]))
	}

	// Abort the initial real mux hop -> triggers rebuild: attempt 1 hangs on
	// blackhole until 3s rebuildAttemptTimeout, attempt 2 resumes real session.
	tStart := time.Now()
	firstHop.Abort()

	if _, err := end.Write([]byte("world")); err != nil {
		t.Fatalf("write across rebuild: %v", err)
	}
	if _, err := io.ReadFull(end, rep[:]); err != nil {
		t.Fatalf("read across rebuild: %v", err)
	}
	if string(rep[:]) != "world" {
		t.Fatalf("got %q, want world", string(rep[:]))
	}
	elapsed := time.Since(tStart)
	dur1 := time.Duration(attempt1Dur.Load())
	t.Logf("E2E_REBUILD_TIMEOUT_3S attempt1=%v total_recovery=%v rebuild_attempts=%d", dur1, elapsed, rebuildAttempts.Load())
	if dur1 < 2500*time.Millisecond || dur1 > 4500*time.Millisecond {
		t.Fatalf("rebuild attempt 1 timeout = %v, want ~3s (old ConnectTimeout was 10s)", dur1)
	}
	if elapsed > 6*time.Second {
		t.Fatalf("total recovery took %v, expected < 6s with 3s rebuildAttemptTimeout", elapsed)
	}
}

// TestE2EHeldLinkDegradedTrafficContinuation verifies that when the sole Link
// transitions into held state (without closing the underlying TCP connection),
// both existing and newly opened TCP sessions continue carrying traffic.
func TestE2EHeldLinkDegradedTrafficContinuation(t *testing.T) {
	var proxy *pausingProxy
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Networks[0].FailoverTime = 1200
		target := strings.TrimPrefix(s.Agents[1].Endpoints[0].URL, "tcp://")
		proxy = newPausingProxy(t, target)
		s.Agents[1].Endpoints[0].URL = "tcp://" + proxy.port()
		s.Agents[0].Endpoints = []model.Endpoint{}
	})

	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9213}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	existing, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9213, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer existing.Close()
	if _, err := existing.Write([]byte("init")); err != nil {
		t.Fatal(err)
	}
	var buf [4]byte
	if _, err := io.ReadFull(existing, buf[:]); err != nil {
		t.Fatal(err)
	}

	// Pause proxy until agent[0] records EventLinkHeld on its sole Link.
	beforeSeq := uint64(0)
	for _, ev := range agents[0].Events(0) {
		beforeSeq = max(beforeSeq, ev.Seq)
	}
	proxy.paused.Store(true)
	waitFor(t, 5*time.Second, "sole link to enter held", func() bool {
		for _, ev := range agents[0].Events(beforeSeq) {
			if ev.Kind == model.EventLinkHeld {
				return true
			}
		}
		return false
	})
	// Unpause while the Link is still held and immediately push traffic on both
	// the existing stream and a brand-new stream.
	proxy.paused.Store(false)

	msg := make([]byte, 64<<10)
	for i := range msg {
		msg[i] = byte(i)
	}
	if _, err := existing.Write(msg); err != nil {
		t.Fatalf("existing stream write during/after held: %v", err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(existing, got); err != nil {
		t.Fatalf("existing stream read during/after held: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("existing stream payload mismatch")
	}

	fresh, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9213, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatalf("new stream dial during/after held: %v", err)
	}
	defer fresh.Close()
	if _, err := fresh.Write(msg); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(fresh, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatal("fresh stream payload mismatch")
	}
	t.Logf("E2E_HELD_LINK_DEGRADED existing_and_fresh_64KB=ok")
}

// fifoDelayUDPProxy forwards real UDP datagrams between client and target with
// fixed one-way delay in strict FIFO order (avoiding Linux lo per-CPU softnet
// reordering).
type fifoDelayUDPProxy struct {
	pc      net.PacketConn
	target  *net.UDPAddr
	oneWay  time.Duration
	stop    chan struct{}
	once    sync.Once
	mu      sync.Mutex
	client  net.Addr
	toSrv   chan udpDelayedPkt
	toCli   chan udpDelayedPkt
}

type udpDelayedPkt struct {
	data []byte
	at   time.Time
}

func newFIFODelayUDPProxy(t *testing.T, target string, oneWay time.Duration) *fifoDelayUDPProxy {
	t.Helper()
	tAddr, err := net.ResolveUDPAddr("udp4", target)
	if err != nil {
		t.Fatal(err)
	}
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if uc, ok := pc.(*net.UDPConn); ok {
		setTestUDPReadBuffer(uc, 7<<20)
		_ = uc.SetWriteBuffer(7 << 20)
	}
	p := &fifoDelayUDPProxy{
		pc:     pc,
		target: tAddr,
		oneWay: oneWay,
		stop:   make(chan struct{}),
		toSrv:  make(chan udpDelayedPkt, 8192),
		toCli:  make(chan udpDelayedPkt, 8192),
	}
	t.Cleanup(func() {
		p.once.Do(func() { close(p.stop) })
		pc.Close()
	})
	pump := func(ch chan udpDelayedPkt, toServer bool) {
		timer := time.NewTimer(0)
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		defer timer.Stop()
		for {
			select {
			case <-p.stop:
				return
			case pkt := <-ch:
				if d := time.Until(pkt.at); d > 0 {
					timer.Reset(d)
					select {
					case <-p.stop:
						return
					case <-timer.C:
					}
				}
				if toServer {
					_, _ = pc.WriteTo(pkt.data, p.target)
				} else {
					p.mu.Lock()
					cli := p.client
					p.mu.Unlock()
					if cli != nil {
						_, _ = pc.WriteTo(pkt.data, cli)
					}
				}
			}
		}
	}
	go pump(p.toSrv, true)
	go pump(p.toCli, false)
	go func() {
		buf := make([]byte, 65535)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			cp := append([]byte(nil), buf[:n]...)
			item := udpDelayedPkt{data: cp, at: time.Now().Add(oneWay)}
			if addr.String() == p.target.String() {
				select {
				case p.toCli <- item:
				case <-p.stop:
					return
				}
			} else {
				p.mu.Lock()
				p.client = addr
				p.mu.Unlock()
				select {
				case p.toSrv <- item:
				case <-p.stop:
					return
				}
			}
		}
	}()
	return p
}

func (p *fifoDelayUDPProxy) addr() string { return p.pc.LocalAddr().String() }

// TestE2EUDPQueue2048SingleStreamZeroDrop verifies that with udpQueueSize=2048
// and link queueSize=2048, a single TCP stream over an 80ms RTT UDP Link runs
// with zero userspace Link drops during slow-start and steady transfer.
func TestE2EUDPQueue2048SingleStreamZeroDrop(t *testing.T) {
	var proxy *fifoDelayUDPProxy
	agents, devices, state := graphAgents(t, model.UDP, streamOptions{}, 2, 1, func(s *model.State) {
		s.Networks[0].TCPProxy = false
		target := strings.TrimPrefix(s.Agents[1].Endpoints[0].URL, "udp://")
		proxy = newFIFODelayUDPProxy(t, target, 40*time.Millisecond)
		s.Agents[1].Endpoints[0].URL = "udp://" + proxy.addr()
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	_ = proxy
	// Configure 4 MiB buffers (2 MiB window ≈ 1536 packets: overflows old 256/512
	// queues, fits cleanly inside 2048 queues even under -race) and disable RACK.
	for _, dev := range devices {
		rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 256 << 10, Max: 4 << 20}
		snd := tcpip.TCPSendBufferSizeRangeOption{Min: tcp.MinBufferSize, Default: 256 << 10, Max: 4 << 20}
		rec := tcpip.TCPRecovery(0)
		_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rcv)
		_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &snd)
		_ = dev.stack.SetTransportProtocolOption(tcp.ProtocolNumber, &rec)
	}

	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9214}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		payload := make([]byte, 64<<10)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for {
			if _, err := c.Write(payload); err != nil {
				return
			}
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := devices[0].dialTCP(ctx, tcpip.AddrFrom4(address.As4()), 9214, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	buf := make([]byte, 64<<10)
	// Warmup 1s, measure 3s steady.
	warmEnd := time.Now().Add(time.Second)
	for time.Now().Before(warmEnd) {
		if _, err := c.Read(buf); err != nil {
			t.Fatal(err)
		}
	}
	var gotBytes int64
	start := time.Now()
	measureEnd := start.Add(3 * time.Second)
	for time.Now().Before(measureEnd) {
		n, err := c.Read(buf)
		gotBytes += int64(n)
		if err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	c.Close()

	var droppedA, droppedB uint64
	for _, st := range agents[0].Report() {
		droppedA += st.Dropped
	}
	for _, st := range agents[1].Report() {
		droppedB += st.Dropped
	}
	mbps := float64(gotBytes) * 8 / elapsed.Seconds() / 1e6
	t.Logf("E2E_UDP_2048_80MS mbps=%.1f dropped_a=%d dropped_b=%d", mbps, droppedA, droppedB)
	if droppedA != 0 || droppedB != 0 {
		t.Fatalf("userspace Link drops on 80ms single-stream UDP: dropped_a=%d dropped_b=%d", droppedA, droppedB)
	}
	if mbps < 80 {
		t.Fatalf("80ms single-stream UDP throughput = %.1f Mbps, want >= 80 Mbps", mbps)
	}
}

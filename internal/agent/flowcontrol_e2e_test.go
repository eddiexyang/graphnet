package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net"
	"net/netip"
	"runtime"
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
	buf := make([]byte, 32<<10)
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
	var proxy *delayTCPProxy
	agents, devices, state := graphAgents(t, model.TCP, streamOptions{}, 2, 1, func(s *model.State) {
		target := strings.TrimPrefix(s.Agents[1].Endpoints[0].URL, "tcp://")
		proxy = newDelayTCPProxy(t, target, 40*time.Millisecond)
		s.Agents[1].Endpoints[0].URL = "tcp://" + proxy.addr()
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	_ = proxy
	address := state.Networks[0].Nodes[1].Address
	ln, err := gonet.ListenTCP(devices[1].stack, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4(address.As4()), Port: 9201}, ipv4.ProtocolNumber)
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
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()

	const nStreams = 4
	const dur = 3 * time.Second
	var totalBytes atomic.Int64
	var peakRetained atomic.Uint64
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range nStreams {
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
	start := time.Now()
	for time.Since(start) < dur {
		if r := agents[0].Counters()["session_retained_bytes"]; r > peakRetained.Load() {
			peakRetained.Store(r)
		}
		time.Sleep(20 * time.Millisecond)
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
	var proxy *delayTCPProxy
	agents, _, _ := graphAgents(t, model.TCP, streamOptions{}, 2, 1, func(s *model.State) {
		// FailoverTime=1800ms -> timeout=900ms, heartbeat=300ms; acceptor gets +300ms margin.
		s.Networks[0].FailoverTime = 1800
		target := strings.TrimPrefix(s.Agents[1].Endpoints[0].URL, "tcp://")
		proxy = newDelayTCPProxy(t, target, 40*time.Millisecond)
		s.Agents[1].Endpoints[0].URL = "tcp://" + proxy.addr()
		s.Agents[0].Endpoints = []model.Endpoint{}
	})
	// Wait for initial link up and RTT measurement.
	time.Sleep(500 * time.Millisecond)
	beforeSeq := uint64(0)
	for _, ev := range agents[1].Events(0) {
		beforeSeq = max(beforeSeq, ev.Seq)
	}
	// Inject a 450ms one-way jitter spike for 400ms: worst-case acceptor
	// confirmation gap (~950-1050ms) exceeds the bare 900ms timeout but stays
	// within the acceptor's 1200ms (+1 heartbeat) margin.
	proxy.setExtraDelay(450 * time.Millisecond)
	time.Sleep(400 * time.Millisecond)
	proxy.setExtraDelay(0)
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
		st := carrier.NewStream(raw, true)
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

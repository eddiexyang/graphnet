package streamproxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
)

type halfPipe struct{ net.Conn }

func (p halfPipe) CloseWrite() error { return p.Close() }

func TestNativeAccessOutputRetainsPacketAndGSO(t *testing.T) {
	packet := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("native payload"))})
	packet.GSOOptions = stack.GSO{Type: stack.GSOTCPv4, MSS: 1228, NeedsCsum: true}
	defer packet.DecRef()
	var packets stack.PacketBufferList
	packets.PushBack(packet)
	calls := 0
	link := &accessLink{Endpoint: channel.New(8, 1280, ""), writeTCP: func(got *stack.PacketBuffer) error {
		calls++
		if got != packet || got.GSOOptions != packet.GSOOptions || string(got.Data().AsRange().ToSlice()) != "native payload" {
			t.Fatal("native output changed packet ownership or offload metadata")
		}
		return nil
	}}
	if n, err := link.WritePackets(packets); n != 1 || err != nil || calls != 1 || link.NumQueued() != 0 {
		t.Fatal("native output entered the packet queue", n, err, calls)
	}
	link.Close()
	if n, err := link.WritePackets(packets); n != 0 || err == nil || calls != 1 {
		t.Fatal("closed native output accepted another packet", n, err)
	}
}

func TestNativeAccessOutputReportsPartialFailure(t *testing.T) {
	var packets stack.PacketBufferList
	for range 2 {
		packets.PushBack(stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData([]byte("data"))}))
	}
	defer packets.DecRef()
	calls := 0
	link := &accessLink{Endpoint: channel.New(8, 1280, ""), writeTCP: func(*stack.PacketBuffer) error {
		calls++
		if calls == 2 {
			return io.ErrClosedPipe
		}
		return nil
	}}
	defer link.Close()
	n, err := link.WritePackets(packets)
	if _, ok := err.(*tcpip.ErrNoBufferSpace); !ok || n != 1 || link.NumQueued() != 0 {
		t.Fatal("native partial failure was not propagated", n, err)
	}
}

func TestEngineCloseInterruptsIncompleteAccessHandshake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	synack := make(chan struct{}, 1)
	engine, err := NewEngine(ctx, 1280, func([]byte) error {
		select {
		case synack <- struct{}{}:
		default:
		}
		return nil
	}, func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error) {
		a, b := net.Pipe()
		b.Close()
		return halfPipe{a}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	application := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(8, 1280, "")
	application.CreateNIC(1, link)
	application.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{})
	application.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	defer func() {
		application.Close()
		for _, ep := range application.CleanupEndpoints() {
			ep.Abort()
		}
		link.Close()
	}()
	go func() {
		conn, _ := gonet.DialContextTCP(ctx, application, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 443}, ipv4.ProtocolNumber)
		if conn != nil {
			conn.Close()
		}
	}()
	p := link.ReadContext(ctx)
	if p == nil {
		t.Fatal("client SYN unavailable")
	}
	view := p.ToView()
	engine.Inject(view.AsSlice())
	view.Release()
	p.DecRef()
	select {
	case <-synack:
	case <-ctx.Done():
		t.Fatal("access handshake not started")
	}
	done := make(chan struct{})
	go func() { engine.Close(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("TCP stack shutdown leaked an incomplete handshake")
	}
}

// An Engine carries as many established connections as the host allows; only
// handshakes in progress are bounded.
func TestEngineCarriesManyConnections(t *testing.T) {
	const connections = 1000
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	application := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(4096, 1280, "")
	application.CreateNIC(1, link)
	application.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{})
	application.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	opened := make(chan struct{}, connections)
	engine, err := NewEngine(ctx, 1280, func(raw []byte) error {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), raw...))})
		link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
		return nil
	}, func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error) {
		a, b := net.Pipe()
		go func() { io.Copy(b, b); b.Close() }()
		opened <- struct{}{}
		return halfPipe{a}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		engine.Close()
		application.Close()
		link.Close()
	}()
	go func() {
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			engine.Inject(view.AsSlice())
			view.Release()
			p.DecRef()
		}
	}()
	conns := make([]net.Conn, connections)
	errs := make(chan error, connections)
	for i := range conns {
		go func() {
			conn, err := gonet.DialContextTCP(ctx, application, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 443}, ipv4.ProtocolNumber)
			conns[i] = conn
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	for range conns {
		select {
		case <-opened:
		case <-ctx.Done():
			t.Fatal("not every connection reached the other side")
		}
	}
	// Every connection is open at once; each still carries bytes.
	for i, conn := range conns {
		defer conn.Close()
		go func() {
			message := []byte{byte(i), byte(i >> 8)}
			got := make([]byte, len(message))
			conn.SetDeadline(time.Now().Add(10 * time.Second))
			_, err := conn.Write(message)
			if err == nil {
				_, err = io.ReadFull(conn, got)
			}
			if err == nil && string(got) != string(message) {
				err = io.ErrUnexpectedEOF
			}
			errs <- err
		}()
	}
	for range conns {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
}

// A client that reconnects from the same port at once is answered, though the
// Engine still holds the previous connection in TIME-WAIT: there the far end
// closed first.
func TestEngineReopensAConnectionInTimeWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	application := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(64, 1280, "")
	application.CreateNIC(1, link)
	application.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{})
	application.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	engine, err := NewEngine(ctx, 1280, func(raw []byte) error {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), raw...))})
		link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
		return nil
	}, func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error) {
		a, b := net.Pipe()
		go func() {
			b.Write([]byte("x"))
			b.Close()
		}()
		return halfPipe{a}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		engine.Close()
		application.Close()
		link.Close()
	}()
	go func() {
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			engine.Inject(view.AsSlice())
			view.Release()
			p.DecRef()
		}
	}()
	local := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), Port: 40001}
	remote := tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 443}
	for i := range 3 {
		var conn *gonet.TCPConn
		for {
			// The client's own last endpoint holds the port until its FIN
			// is acknowledged.
			dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
			conn, err = gonet.DialTCPWithBind(dialCtx, application, local, remote, ipv4.ProtocolNumber)
			dialCancel()
			if err == nil || !strings.Contains(err.Error(), "port is in use") || ctx.Err() != nil {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if err != nil {
			t.Fatalf("connection %d from the same port: %v", i, err)
		}
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		raw, err := io.ReadAll(conn)
		conn.Close()
		if err != nil || string(raw) != "x" {
			t.Fatalf("connection %d: %q, %v", i, raw, err)
		}
	}
}

// A connection the Engine resets counts by where it was refused; one without
// a route is dropped and not counted.
func TestEngineCountsRefusals(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	application := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(64, 1280, "")
	application.CreateNIC(1, link)
	application.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 1}), PrefixLen: 24}}, stack.AddressProperties{})
	application.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	refusals := map[uint16]error{1: ErrRefused, 2: errors.New("no stream"), 3: ErrNoRoute}
	engine, err := NewEngine(ctx, 1280, func(raw []byte) error {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), raw...))})
		link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
		return nil
	}, func(_ context.Context, _, to netip.AddrPort) (Conn, error) {
		return nil, refusals[to.Port()]
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		engine.Close()
		application.Close()
		link.Close()
	}()
	go func() {
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			engine.Inject(view.AsSlice())
			view.Release()
			p.DecRef()
		}
	}()
	dial := func(port uint16) error {
		dialCtx, dialCancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer dialCancel()
		conn, err := gonet.DialContextTCP(dialCtx, application, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: port}, ipv4.ProtocolNumber)
		if conn != nil {
			conn.Close()
		}
		return err
	}
	for port := range uint16(3) {
		if err := dial(port + 1); err == nil {
			t.Fatalf("port %d connected", port+1)
		}
	}
	if remote, local := engine.Refused(); remote != 1 || local != 1 {
		t.Fatalf("refused by a later node %d, here %d; want 1 and 1", remote, local)
	}
}

// The Engine dials a target with the client's tuple; after a connection on
// which it closed first, it dials the same tuple again at once.
func TestEngineDialsATupleStillInTimeWait(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	server := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}, TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol}})
	link := channel.New(64, 1280, "")
	server.CreateNIC(1, link)
	server.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), PrefixLen: 24}}, stack.AddressProperties{})
	server.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}})
	engine, err := NewEngine(ctx, 1280, func(raw []byte) error {
		p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), raw...))})
		link.InjectInbound(ipv4.ProtocolNumber, p)
		p.DecRef()
		return nil
	}, func(context.Context, netip.AddrPort, netip.AddrPort) (Conn, error) {
		return nil, errors.New("no access connections here")
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		engine.Close()
		server.Close()
		link.Close()
	}()
	go func() {
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			engine.Inject(view.AsSlice())
			view.Release()
			p.DecRef()
		}
	}()
	listener, err := gonet.ListenTCP(server, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFrom4([4]byte{10, 0, 0, 2}), Port: 443}, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	from, to := netip.MustParseAddrPort("10.0.0.1:40001"), netip.MustParseAddrPort("10.0.0.2:443")
	for i := range 3 {
		dialCtx, dialCancel := context.WithTimeout(ctx, 3*time.Second)
		conn, err := engine.Dial(dialCtx, from, to)
		dialCancel()
		if err != nil {
			t.Fatalf("connection %d with the same tuple: %v", i, err)
		}
		conn.(net.Conn).SetDeadline(time.Now().Add(3 * time.Second))
		conn.Write([]byte("echo"))
		conn.CloseWrite() // this end closes first
		raw, err := io.ReadAll(conn)
		conn.Close()
		if err != nil || string(raw) != "echo" {
			t.Fatalf("connection %d: %q, %v", i, raw, err)
		}
	}
}

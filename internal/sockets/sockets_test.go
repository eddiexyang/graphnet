package sockets

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A dial with a network context resolves the name with the Lookup hook and
// hands every address to the network, never to a host socket.
func TestDialThroughNetwork(t *testing.T) {
	var looked string
	hostSockets := 0
	ctx := With(context.Background(), Hooks{
		Control: func(string, string, syscall.RawConn) error {
			hostSockets++
			return errors.New("host socket")
		},
		Lookup: func(_ context.Context, network, host string) ([]netip.Addr, error) {
			looked = network + " " + host
			return []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}, nil
		},
	})
	var tried []netip.AddrPort
	server, client := net.Pipe()
	defer server.Close()
	ctx = WithNetwork(ctx, func(ctx context.Context, address netip.AddrPort) (net.Conn, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("network dial without the dialer's timeout")
		}
		tried = append(tried, address)
		if address.Addr() == netip.MustParseAddr("192.0.2.1") {
			return nil, errors.New("no route")
		}
		return client, nil
	})
	conn, err := Dial(ctx, Dialer{Timeout: time.Second}, "tcp", "controller.example:8443")
	if err != nil {
		t.Fatal(err)
	}
	if conn != client {
		t.Fatal("dial did not return the network's connection")
	}
	if looked != "ip controller.example" {
		t.Fatalf("lookup %q", looked)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("192.0.2.1:8443"), netip.MustParseAddrPort("192.0.2.2:8443")}
	if len(tried) != 2 || tried[0] != want[0] || tried[1] != want[1] {
		t.Fatalf("tried %v, want %v", tried, want)
	}
	if hostSockets != 0 {
		t.Fatalf("%d host sockets", hostSockets)
	}

	// A literal address is not looked up; every failure is reported.
	looked, tried = "", nil
	failing := WithNetwork(ctx, func(context.Context, netip.AddrPort) (net.Conn, error) {
		return nil, errors.New("no route")
	})
	if _, err := Dial(failing, Dialer{}, "tcp", "198.51.100.7:443"); err == nil || looked != "" {
		t.Fatalf("literal address: err %v, lookup %q", err, looked)
	}
	if _, err := Dial(failing, Dialer{}, "udp", "198.51.100.7:443"); err == nil {
		t.Fatal("UDP dialed through the network")
	}
}

// Names are resolved by the pure Go resolver, whose sockets to DNS servers
// take the Control hook; a dial reports each address to the observer of its
// context before connecting; Carry moves both to another context.
// Without GoResolver, names are resolved by net.DefaultResolver, as without
// hooks, also when there is a Control hook.
func TestLookupDefaultsToDefaultResolver(t *testing.T) {
	var queried, controlled []string
	saved := net.DefaultResolver
	defer func() { net.DefaultResolver = saved }()
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(_ context.Context, network, address string) (net.Conn, error) {
		queried = append(queried, network+" "+address)
		return nil, errors.New("no DNS in this test")
	}}
	ctx := With(context.Background(), Hooks{Control: func(network, address string, _ syscall.RawConn) error {
		controlled = append(controlled, network+" "+address)
		return nil
	}})
	if Resolver(ctx) != net.DefaultResolver || Resolver(context.Background()) != net.DefaultResolver {
		t.Fatal("the resolver without GoResolver is not net.DefaultResolver")
	}
	if _, err := LookupNetIP(ctx, "ip4", "graphnet-test.example"); err == nil {
		t.Fatal("lookup without DNS succeeded")
	}
	lookups := len(queried)
	if lookups == 0 {
		t.Fatal("LookupNetIP did not use net.DefaultResolver")
	}
	if _, err := Dial(ctx, Dialer{Timeout: time.Second}, "tcp4", "graphnet-test.example:1"); err == nil {
		t.Fatal("dial without DNS succeeded")
	}
	if len(queried) == lookups {
		t.Fatal("Dial did not resolve with net.DefaultResolver")
	}
	if len(controlled) != 0 {
		t.Fatalf("Control ran for %v", controlled)
	}
}

// With GoResolver, LookupNetIP resolves with the pure Go resolver, whose
// sockets to DNS servers take the Control hook.
func TestGoResolverDialsThroughControl(t *testing.T) {
	var controlled []string
	ctx := With(context.Background(), Hooks{GoResolver: true, Control: func(network, address string, _ syscall.RawConn) error {
		controlled = append(controlled, network+" "+address)
		return errors.New("no DNS in this test")
	}})
	if r := Resolver(ctx); r == net.DefaultResolver || !r.PreferGo || r.Dial == nil {
		t.Fatal("GoResolver gives no pure Go resolver with a dial of its own")
	}
	if _, err := LookupNetIP(ctx, "ip4", "graphnet-test.example"); err == nil {
		t.Fatal("lookup without DNS succeeded")
	}
	if len(controlled) == 0 {
		t.Fatal("the DNS socket did not take Control")
	}
	for _, c := range controlled {
		if !strings.HasPrefix(c, "udp") && !strings.HasPrefix(c, "tcp") || !strings.HasSuffix(c, ":53") {
			t.Fatalf("Control ran for %q, not a DNS server", c)
		}
	}
}

func TestResolverAndCarriedDialsTakeTheHooks(t *testing.T) {
	var controlled []string
	ctx := With(context.Background(), Hooks{GoResolver: true, Control: func(network, address string, _ syscall.RawConn) error {
		controlled = append(controlled, network+" "+address)
		return nil
	}})
	resolver := Resolver(ctx)
	if !resolver.PreferGo || resolver.Dial == nil {
		t.Fatal("not the pure Go resolver with a dial of its own")
	}
	// The resolver's connection to a DNS server: UDP connects without a
	// server answering.
	conn, err := resolver.Dial(ctx, "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(controlled) != 1 || controlled[0] != "udp4 127.0.0.1:53" {
		t.Fatalf("DNS socket controls %v", controlled)
	}

	listener, err := Listen(ctx, nil, "tcp4", "127.0.0.1:0")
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
			c.Close()
		}
	}()
	carried := Carry(context.Background(), ctx)
	controlled = nil
	conn, err = Dial(carried, Dialer{Timeout: time.Second}, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(controlled) != 1 {
		t.Fatalf("carried context lost the Control hook: %v", controlled)
	}
	packet, err := ListenPacket(ctx, nil, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	packet.Close()
	if len(controlled) != 2 || !strings.HasPrefix(controlled[1], "udp4 ") {
		t.Fatalf("packet socket controls %v", controlled)
	}
}

// Under a Registry hook every connected socket, dialed, accepted or the
// resolver's, holds its tuple, protocol, local port and peer, from its
// connect to its close; without one nothing is held and the sockets are the
// kernel's own types.
func TestRegistryHoldsSocketsWhileOpen(t *testing.T) {
	plain, err := Listen(context.Background(), nil, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	go func() {
		for {
			c, err := plain.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	conn, err := Dial(context.Background(), Dialer{Timeout: time.Second}, "tcp", plain.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := conn.(*net.TCPConn); !ok {
		t.Fatalf("without a Registry a dial returns %T", conn)
	}
	conn.Close()

	registry := NewRegistry()
	ctx := With(context.Background(), Hooks{Registry: registry, GoResolver: true})
	listener, err := Listen(ctx, nil, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := listener.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	dialed, err := Dial(Carry(context.Background(), ctx), Dialer{Timeout: time.Second}, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server := <-accepted
	tuple := func(c net.Conn) Tuple {
		local, remote := c.LocalAddr().(*net.TCPAddr), c.RemoteAddr().(*net.TCPAddr)
		return Tuple{TCP, uint16(local.Port), remote.AddrPort()}
	}
	if !registry.Has(tuple(dialed)) || !registry.Has(tuple(server)) || registry.Len() != 2 {
		t.Fatalf("dialed %v, accepted %v: registry holds %d", tuple(dialed), tuple(server), registry.Len())
	}
	if raw, ok := TCPSocket(dialed); !ok || raw == nil {
		t.Fatalf("no TCP socket in %T", dialed)
	}
	// Another port, protocol or peer is not the socket's.
	other := tuple(dialed)
	other.Local++
	if registry.Has(other) || registry.Has(Tuple{UDP, tuple(dialed).Local, tuple(dialed).Remote}) {
		t.Fatal("a tuple no socket has is held")
	}
	dialTuple := tuple(dialed)
	dialed.Close()
	dialed.Close()
	if registry.Has(dialTuple) || registry.Len() != 1 {
		t.Fatalf("a closed socket is still held: %d", registry.Len())
	}
	server.Close()
	dns, err := Resolver(ctx).Dial(ctx, "udp", "127.0.0.1:53")
	if err != nil {
		t.Fatal(err)
	}
	local := dns.LocalAddr().(*net.UDPAddr)
	if !registry.Has(Tuple{UDP, uint16(local.Port), netip.MustParseAddrPort("127.0.0.1:53")}) {
		t.Fatal("the resolver's socket is not held")
	}
	dns.Close()
	if registry.Len() != 0 {
		t.Fatalf("registry holds %d after every socket closed", registry.Len())
	}
	// Two holders of one tuple keep it until both removed it.
	tcp := Tuple{TCP, 1, netip.MustParseAddrPort("[::ffff:192.0.2.1]:2")}
	first, second := registry.Add(tcp), registry.Add(tcp)
	first()
	first()
	if !registry.Has(Tuple{TCP, 1, netip.MustParseAddrPort("192.0.2.1:2")}) {
		t.Fatal("a tuple another holder keeps was removed")
	}
	second()
	if registry.Len() != 0 {
		t.Fatal("a tuple both holders removed is kept")
	}
}

// A dial holds its socket from before it connects: the listener already
// finds it held when it accepts, as the first SYN was sent from it. A
// connect that fails leaves nothing held, and a dial from a given address
// on a port the host picks is held by the port it got.
func TestRegistryHoldsADialBeforeItConnects(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	server := netip.MustParseAddrPort(listener.Addr().String())
	registry := NewRegistry()
	ctx := With(context.Background(), Hooks{Registry: registry})
	heldAtAccept := make(chan bool, 4)
	go func() {
		for {
			c, err := listener.Accept()
			if err != nil {
				return
			}
			client := c.RemoteAddr().(*net.TCPAddr)
			heldAtAccept <- registry.Has(Tuple{TCP, uint16(client.Port), server})
			c.Close()
		}
	}()
	for _, local := range []net.Addr{nil, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}} {
		conn, err := Dial(ctx, Dialer{Timeout: time.Second, LocalAddr: local}, "tcp4", server.String())
		if err != nil {
			t.Fatalf("from %v: %v", local, err)
		}
		if !<-heldAtAccept {
			t.Fatalf("from %v: the socket was not held when the listener accepted it", local)
		}
		port := uint16(conn.LocalAddr().(*net.TCPAddr).Port)
		if !registry.Has(Tuple{TCP, port, server}) || registry.Len() != 1 {
			t.Fatalf("from %v: registry holds %d, not the socket's port %d", local, registry.Len(), port)
		}
		conn.Close()
		if registry.Len() != 0 {
			t.Fatalf("from %v: registry holds %d after the socket closed", local, registry.Len())
		}
	}
	// A refused connect is removed with its socket.
	refused, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := refused.Addr().String()
	refused.Close()
	if _, err := Dial(ctx, Dialer{Timeout: time.Second}, "tcp4", address); err == nil {
		t.Fatal("a dial to a closed port connected")
	}
	if registry.Len() != 0 {
		t.Fatalf("registry holds %d after a refused connect", registry.Len())
	}
	// UDP alike.
	udp, err := Dial(ctx, Dialer{}, "udp4", "127.0.0.1:9")
	if err != nil {
		t.Fatal(err)
	}
	port := uint16(udp.LocalAddr().(*net.UDPAddr).Port)
	if !registry.Has(Tuple{UDP, port, netip.MustParseAddrPort("127.0.0.1:9")}) || registry.Len() != 1 {
		t.Fatalf("the UDP socket is not held: %d", registry.Len())
	}
	udp.Close()
	if registry.Len() != 0 {
		t.Fatalf("registry holds %d after the UDP socket closed", registry.Len())
	}
}

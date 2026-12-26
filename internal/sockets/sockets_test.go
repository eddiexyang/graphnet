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

func TestResolverAndObserverTakeTheHooks(t *testing.T) {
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
	var observed []netip.AddrPort
	observe := func(a netip.AddrPort) { observed = append(observed, a) }
	carried := Carry(context.Background(), WithDialObserver(ctx, observe))
	controlled = nil
	conn, err = Dial(carried, Dialer{Timeout: time.Second}, "tcp", listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if len(observed) != 1 || observed[0].String() != listener.Addr().String() {
		t.Fatalf("observed %v, dialed %s", observed, listener.Addr())
	}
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

package sockets

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"syscall"
	"time"
)

// Hooks are applied to every socket GraphNet creates and every name it resolves.
type Hooks struct {
	// Control runs after GraphNet's own socket options, before bind/connect.
	Control func(network, address string, c syscall.RawConn) error
	// Lookup resolves host for network "ip", "ip4" or "ip6".
	Lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	// GoResolver resolves names, when there is no Lookup, with the pure Go
	// resolver, whose sockets to DNS servers take Control like every other
	// socket. Without it, net.DefaultResolver resolves them.
	GoResolver bool
	// Registry, when set, holds every socket made under these hooks that
	// connects to a peer, from its connect to its close.
	Registry *Registry
}

type hooksKey struct{}

// With returns a context whose sockets and lookups use hooks.
func With(ctx context.Context, hooks Hooks) context.Context {
	return context.WithValue(ctx, hooksKey{}, hooks)
}

// From returns the hooks of ctx, or none.
func From(ctx context.Context) Hooks {
	hooks, _ := ctx.Value(hooksKey{}).(Hooks)
	return hooks
}

// Carry returns dst with the hooks of src, for a dial that runs under
// another context than the one it is made for.
func Carry(dst, src context.Context) context.Context {
	if src == nil {
		return dst
	}
	if hooks, ok := src.Value(hooksKey{}).(Hooks); ok {
		dst = With(dst, hooks)
	}
	return dst
}

// Control chains own, GraphNet's socket options, with the hook of ctx.
func Control(ctx context.Context, own func(network, address string, c syscall.RawConn) error) func(network, address string, c syscall.RawConn) error {
	hook := From(ctx).Control
	if hook == nil {
		return own
	}
	return func(network, address string, c syscall.RawConn) error {
		if own != nil {
			if err := own(network, address, c); err != nil {
				return err
			}
		}
		return hook(network, address, c)
	}
}

// Resolver returns the resolver of ctx: net.DefaultResolver, or with the
// GoResolver hook the pure Go resolver, whose sockets to DNS servers take the
// Control hook of ctx.
func Resolver(ctx context.Context) *net.Resolver {
	if !From(ctx).GoResolver {
		return net.DefaultResolver
	}
	control, registry := Control(ctx, nil), From(ctx).Registry
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
		pending := newEarly(registry)
		d := net.Dialer{}
		d.Control, d.LocalAddr = pending.wrap(control, nil)
		conn, err := d.DialContext(ctx, network, address)
		if pending == nil || err != nil {
			pending.done(nil, err)
			return conn, err
		}
		return pending.done(conn, nil), nil
	}}
}

// LookupNetIP resolves host with the hook of ctx, or the resolver of ctx.
func LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	if lookup := From(ctx).Lookup; lookup != nil {
		return lookup(ctx, network, host)
	}
	return Resolver(ctx).LookupNetIP(ctx, network, host)
}

// Dialer holds the options of a connection GraphNet dials. Code that runs in
// an Agent opens sockets only through this package, so that the hooks of its
// context reach every one of them.
type Dialer struct {
	Timeout   time.Duration
	KeepAlive time.Duration
	LocalAddr net.Addr
	// Control sets GraphNet's own socket options; the hook of the context
	// runs after it.
	Control func(network, address string, c syscall.RawConn) error
}

// DialContext dials as Dial does, for an http.Transport.
func (d Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return Dial(ctx, d, network, address)
}

// host is the net.Dialer of d under ctx; with pending, each socket it
// opens is added to a Registry before it connects.
func (d Dialer) host(ctx context.Context, pending *early) *net.Dialer {
	control, local := pending.wrap(Control(ctx, d.Control), d.LocalAddr)
	return &net.Dialer{Timeout: d.Timeout, KeepAlive: d.KeepAlive, LocalAddr: local, Control: control, Resolver: Resolver(ctx)}
}

// NetworkDial connects to a TCP address through a network GraphNet runs,
// instead of a host socket.
type NetworkDial func(ctx context.Context, address netip.AddrPort) (net.Conn, error)

type networkKey struct{}

// WithNetwork returns a context whose TCP dials go through dial. Only the
// dials made with this context use it; the hooks of ctx still resolve names.
func WithNetwork(ctx context.Context, dial NetworkDial) context.Context {
	return context.WithValue(ctx, networkKey{}, dial)
}

// Dial connects with dialer's options plus the hooks of ctx. With a Lookup
// hook, a host name is resolved by it and each address is tried in turn;
// otherwise the resolver of ctx resolves it. A context from WithNetwork
// dials each address through that network. With a Registry hook, each
// socket is held in it from before it connects until it closes, or its
// connect failed.
func Dial(ctx context.Context, dialer Dialer, network, address string) (net.Conn, error) {
	if through, _ := ctx.Value(networkKey{}).(NetworkDial); through != nil {
		return dialNetwork(ctx, dialer, network, address, through)
	}
	pending := newEarly(From(ctx).Registry)
	conn, err := dialHost(ctx, dialer, network, address, pending)
	if err != nil {
		pending.done(nil, err)
		return nil, err
	}
	if pending == nil {
		return conn, nil
	}
	return pending.done(conn, nil), nil
}

func dialHost(ctx context.Context, dialer Dialer, network, address string, pending *early) (net.Conn, error) {
	d := dialer.host(ctx, pending)
	lookup := From(ctx).Lookup
	host, port, err := net.SplitHostPort(address)
	if err != nil || lookup == nil {
		return d.DialContext(ctx, network, address)
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return d.DialContext(ctx, network, address)
	}
	family := "ip"
	switch network {
	case "tcp4", "udp4":
		family = "ip4"
	case "tcp6", "udp6":
		family = "ip6"
	}
	addresses, err := lookup(ctx, family, host)
	if err != nil {
		return nil, err
	}
	var errs error
	for _, a := range addresses {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(a.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
		errs = errors.Join(errs, err)
	}
	if errs == nil {
		errs = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	return nil, errs
}

// Listen opens a stream listener with GraphNet's socket options control
// plus the hooks of ctx. With a Registry hook, each connection it accepts is
// held in it until it closes.
func Listen(ctx context.Context, control func(network, address string, c syscall.RawConn) error, network, address string) (net.Listener, error) {
	config := net.ListenConfig{Control: Control(ctx, control)}
	listener, err := config.Listen(ctx, network, address)
	if err != nil {
		return nil, err
	}
	if registry := From(ctx).Registry; registry != nil {
		return heldListener{listener, registry}, nil
	}
	return listener, nil
}

// ListenPacket opens a packet socket with GraphNet's socket options control
// plus the hooks of ctx. Its owner holds each peer it sends to in the
// Registry of ctx, if any.
func ListenPacket(ctx context.Context, control func(network, address string, c syscall.RawConn) error, network, address string) (net.PacketConn, error) {
	config := net.ListenConfig{Control: Control(ctx, control)}
	return config.ListenPacket(ctx, network, address)
}

// dialNetwork resolves address as Dial does and dials each address through
// the network, each within dialer's timeout.
func dialNetwork(ctx context.Context, dialer Dialer, network, address string, through NetworkDial) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("dial %s %s through the network: only TCP is supported", network, address)
	}
	host, rawPort, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("dial %s: invalid port %q", address, rawPort)
	}
	family := "ip"
	switch network {
	case "tcp4":
		family = "ip4"
	case "tcp6":
		family = "ip6"
	}
	var addresses []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addresses = []netip.Addr{ip}
	} else if addresses, err = LookupNetIP(ctx, family, host); err != nil {
		return nil, err
	}
	var errs error
	for _, a := range addresses {
		attempt, cancel := ctx, context.CancelFunc(func() {})
		if dialer.Timeout > 0 {
			attempt, cancel = context.WithTimeout(ctx, dialer.Timeout)
		}
		conn, err := through(attempt, netip.AddrPortFrom(a.Unmap(), uint16(port)))
		cancel()
		if err == nil {
			return conn, nil
		}
		errs = errors.Join(errs, err)
		if ctx.Err() != nil {
			break
		}
	}
	if errs == nil {
		errs = &net.DNSError{Err: "no addresses", Name: host, IsNotFound: true}
	}
	return nil, errs
}

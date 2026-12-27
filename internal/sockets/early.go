package sockets

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
)

// early holds the sockets a dial adds to a Registry before they connect, so
// that the first packet a socket sends, a TCP SYN, already matches: a socket
// that would connect from a port the host picks binds first, to learn it.
type early struct {
	registry *Registry
	mu       sync.Mutex
	added    map[Tuple]func()
	// ended is set once the dial returned: a socket of an attempt still
	// running then, which the dialer closes, is not kept.
	ended bool
}

func newEarly(registry *Registry) *early {
	if registry == nil {
		return nil
	}
	return &early{registry: registry, added: map[Tuple]func(){}}
}

// wrap returns the Control and local address a dialer uses to add each
// socket before it connects: next runs first, then the socket binds to
// local, unless the dialer binds it to a port of its own, and is added.
// Where a socket cannot bind early, it returns next and local as they are,
// and the connected socket is added.
func (e *early) wrap(next func(network, address string, c syscall.RawConn) error, local net.Addr) (func(network, address string, c syscall.RawConn) error, net.Addr) {
	if e == nil || !canBindEarly {
		return next, local
	}
	var bind netip.Addr
	var port uint16
	switch a := local.(type) {
	case nil:
	case *net.TCPAddr:
		if a.Zone != "" {
			return next, local
		}
		bind, _ = netip.AddrFromSlice(a.IP)
		port = uint16(a.Port)
	case *net.UDPAddr:
		if a.Zone != "" {
			return next, local
		}
		bind, _ = netip.AddrFromSlice(a.IP)
		port = uint16(a.Port)
	default:
		return next, local
	}
	if port == 0 {
		// The socket binds itself, here, to learn its port.
		local = nil
	}
	return func(network, address string, c syscall.RawConn) error {
		if next != nil {
			if err := next(network, address, c); err != nil {
				return err
			}
		}
		var protocol uint8
		switch {
		case strings.HasPrefix(network, "tcp"):
			protocol = TCP
		case strings.HasPrefix(network, "udp"):
			protocol = UDP
		default:
			return nil
		}
		remote, err := netip.ParseAddrPort(address)
		if err != nil {
			return nil
		}
		from := port
		if from == 0 {
			if from, err = bindEarly(c, strings.HasSuffix(network, "6"), bind); err != nil {
				return err
			}
		}
		e.add(Tuple{protocol, from, remote})
		return nil
	}, local
}

func (e *early) add(t Tuple) {
	remove := e.registry.Add(t)
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ended {
		remove()
		return
	}
	t.Remote = netip.AddrPortFrom(t.Remote.Addr().Unmap(), t.Remote.Port())
	if previous := e.added[t]; previous != nil {
		previous()
	}
	e.added[t] = remove
}

// done ends the dial: a connected socket keeps its tuple until it closes;
// the sockets of every failed attempt are removed.
func (e *early) done(conn net.Conn, err error) net.Conn {
	if e == nil {
		return conn
	}
	e.mu.Lock()
	added := e.added
	e.added, e.ended = nil, true
	e.mu.Unlock()
	var keep func()
	if err == nil {
		if t, ok := tupleOf(conn); ok {
			keep = added[t]
			delete(added, t)
		}
	}
	for _, remove := range added {
		remove()
	}
	if err != nil {
		return nil
	}
	if keep == nil {
		return hold(e.registry, conn)
	}
	switch c := conn.(type) {
	case *net.TCPConn:
		return &TCPConn{TCPConn: c, remove: keep}
	case *net.UDPConn:
		return &UDPConn{UDPConn: c, remove: keep}
	}
	keep()
	return conn
}

// tupleOf is the tuple of a connected socket.
func tupleOf(conn net.Conn) (Tuple, bool) {
	switch c := conn.(type) {
	case *net.TCPConn:
		local, _ := c.LocalAddr().(*net.TCPAddr)
		remote, _ := c.RemoteAddr().(*net.TCPAddr)
		if local != nil && remote != nil {
			r := remote.AddrPort()
			return Tuple{TCP, uint16(local.Port), netip.AddrPortFrom(r.Addr().Unmap(), r.Port())}, true
		}
	case *net.UDPConn:
		local, _ := c.LocalAddr().(*net.UDPAddr)
		remote, _ := c.RemoteAddr().(*net.UDPAddr)
		if local != nil && remote != nil {
			r := remote.AddrPort()
			return Tuple{UDP, uint16(local.Port), netip.AddrPortFrom(r.Addr().Unmap(), r.Port())}, true
		}
	}
	return Tuple{}, false
}

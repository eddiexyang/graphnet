package sockets

import (
	"net"
	"net/netip"
	"sync"
)

// Protocol numbers of the sockets a Registry holds.
const (
	TCP uint8 = 6
	UDP uint8 = 17
)

// Tuple is what a packet sent by one of the Agent's sockets carries: the
// protocol, the socket's local port as source port and the socket's peer as
// destination. The source address is left out: the host picks it by the
// route the packet takes.
type Tuple struct {
	Protocol uint8
	Local    uint16
	Remote   netip.AddrPort
}

// Registry holds the tuples of the sockets the Agent has open underneath:
// each one is added before its socket connects or starts to send to a peer,
// and removed when its connect failed, or it closes or stops.
type Registry struct {
	mu     sync.Mutex
	counts map[Tuple]int
	open   sync.Map // Tuple → struct{}
}

// NewRegistry returns an empty Registry.
func NewRegistry() *Registry { return &Registry{counts: map[Tuple]int{}} }

// Add adds t, and returns what removes it; calling that more than once
// removes it once. Several sockets can add the same tuple, which stays until
// each one removed it.
func (r *Registry) Add(t Tuple) (remove func()) {
	if r == nil || !t.Remote.IsValid() || t.Local == 0 {
		return func() {}
	}
	t.Remote = netip.AddrPortFrom(t.Remote.Addr().Unmap(), t.Remote.Port())
	r.mu.Lock()
	r.counts[t]++
	r.open.Store(t, struct{}{})
	r.mu.Unlock()
	return sync.OnceFunc(func() {
		r.mu.Lock()
		if r.counts[t]--; r.counts[t] <= 0 {
			delete(r.counts, t)
			r.open.Delete(t)
		}
		r.mu.Unlock()
	})
}

// Has reports whether a socket of the Agent has t open.
func (r *Registry) Has(t Tuple) bool {
	if r == nil {
		return false
	}
	t.Remote = netip.AddrPortFrom(t.Remote.Addr().Unmap(), t.Remote.Port())
	_, ok := r.open.Load(t)
	return ok
}

// Len is the number of tuples held, for tests.
func (r *Registry) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.counts)
}

// TCPConn is a connected TCP socket held in a Registry until it closes.
type TCPConn struct {
	*net.TCPConn
	remove func()
}

// Close closes the socket and removes it from the Registry.
func (c *TCPConn) Close() error {
	err := c.TCPConn.Close()
	c.remove()
	return err
}

// NetConn returns the socket itself.
func (c *TCPConn) NetConn() net.Conn { return c.TCPConn }

// UDPConn is a connected UDP socket held in a Registry until it closes.
type UDPConn struct {
	*net.UDPConn
	remove func()
}

// Close closes the socket and removes it from the Registry.
func (c *UDPConn) Close() error {
	err := c.UDPConn.Close()
	c.remove()
	return err
}

// NetConn returns the socket itself.
func (c *UDPConn) NetConn() net.Conn { return c.UDPConn }

// TCPSocket returns the TCP socket of conn, held in a Registry or not.
func TCPSocket(conn net.Conn) (*net.TCPConn, bool) {
	switch c := conn.(type) {
	case *net.TCPConn:
		return c, true
	case *TCPConn:
		return c.TCPConn, true
	}
	return nil, false
}

// hold adds a connected socket to registry until it closes; without a
// registry, or for another kind of connection, it returns conn as it is.
func hold(registry *Registry, conn net.Conn) net.Conn {
	if registry == nil {
		return conn
	}
	switch c := conn.(type) {
	case *net.TCPConn:
		local, remote := c.LocalAddr().(*net.TCPAddr), c.RemoteAddr().(*net.TCPAddr)
		if local == nil || remote == nil {
			return conn
		}
		return &TCPConn{TCPConn: c, remove: registry.Add(Tuple{TCP, uint16(local.Port), remote.AddrPort()})}
	case *net.UDPConn:
		local, _ := c.LocalAddr().(*net.UDPAddr)
		remote, _ := c.RemoteAddr().(*net.UDPAddr)
		if local == nil || remote == nil {
			return conn
		}
		return &UDPConn{UDPConn: c, remove: registry.Add(Tuple{UDP, uint16(local.Port), remote.AddrPort()})}
	}
	return conn
}

// heldListener adds each connection it accepts to a Registry.
type heldListener struct {
	net.Listener
	registry *Registry
}

func (l heldListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return hold(l.registry, conn), nil
}

package underlay

import (
	"context"
	"os"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

const goos = "darwin"

// bindSocket binds a socket with IP_BOUND_IF or IPV6_BOUND_IF.
func bindSocket(fd uintptr, family, index int) error {
	if family == 6 {
		return unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index)
	}
	return unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index)
}

// defaultRoutes lists the routes to 0.0.0.0/0 and ::/0 of the routing table.
func defaultRoutes() ([]defaultRoute, error) {
	raw, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, raw)
	if err != nil {
		return nil, err
	}
	var routes []defaultRoute
	for _, message := range messages {
		m, ok := message.(*route.RouteMessage)
		if !ok || m.Flags&unix.RTF_UP == 0 || m.Flags&unix.RTF_HOST != 0 || len(m.Addrs) <= unix.RTAX_DST {
			continue
		}
		family := 0
		switch dst := m.Addrs[unix.RTAX_DST].(type) {
		case *route.Inet4Addr:
			if dst.IP == [4]byte{} {
				family = 4
			}
		case *route.Inet6Addr:
			if dst.IP == [16]byte{} {
				family = 6
			}
		}
		if family == 0 || !zeroMask(m.Addrs) {
			continue
		}
		routes = append(routes, defaultRoute{Family: family, Index: m.Index, Scoped: m.Flags&unix.RTF_IFSCOPE != 0})
	}
	return routes, nil
}

func zeroMask(addrs []route.Addr) bool {
	if len(addrs) <= unix.RTAX_NETMASK || addrs[unix.RTAX_NETMASK] == nil {
		return true
	}
	switch mask := addrs[unix.RTAX_NETMASK].(type) {
	case *route.Inet4Addr:
		return mask.IP == [4]byte{}
	case *route.Inet6Addr:
		return mask.IP == [16]byte{}
	}
	return false
}

// subscribeRoutes calls notify for each message of a routing socket until
// ctx ends.
func subscribeRoutes(ctx context.Context, notify func()) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, unix.AF_UNSPEC)
	if err != nil {
		return err
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return err
	}
	socket := os.NewFile(uintptr(fd), "route")
	context.AfterFunc(ctx, func() { socket.Close() })
	go func() {
		buffer := make([]byte, 2048)
		for {
			if _, err := socket.Read(buffer); err != nil {
				return
			}
			notify()
		}
	}()
	return nil
}

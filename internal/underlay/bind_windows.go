package underlay

import (
	"context"
	"encoding/binary"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
)

const goos = "windows"

// IP_UNICAST_IF and IPV6_UNICAST_IF of ws2ipdef.h.
const (
	ipUnicastIF   = 31
	ipv6UnicastIF = 31
)

// bindSocket sends a socket's unicast traffic out of the interface with
// IP_UNICAST_IF, whose index is in network byte order, or IPV6_UNICAST_IF.
func bindSocket(fd uintptr, family, index int) error {
	if family == 6 {
		return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IPV6, ipv6UnicastIF, index)
	}
	var network [4]byte
	binary.BigEndian.PutUint32(network[:], uint32(index))
	return windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_IP, ipUnicastIF, int(int32(binary.NativeEndian.Uint32(network[:]))))
}

// defaultRoutes lists the routes to 0.0.0.0/0 and ::/0, each with the
// metric Windows orders them by: the route's plus its interface's.
func defaultRoutes() ([]defaultRoute, error) {
	rows, err := winipcfg.GetIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return nil, err
	}
	var routes []defaultRoute
	for i := range rows {
		row := &rows[i]
		prefix := row.DestinationPrefix.Prefix()
		if prefix.Bits() != 0 || row.Loopback {
			continue
		}
		family, af := 6, winipcfg.AddressFamily(windows.AF_INET6)
		if prefix.Addr().Is4() {
			family, af = 4, windows.AF_INET
		}
		metric := uint64(row.Metric)
		if iface, err := row.InterfaceLUID.IPInterface(af); err == nil {
			metric += uint64(iface.Metric)
		}
		routes = append(routes, defaultRoute{Family: family, Index: int(row.InterfaceIndex), Metric: metric})
	}
	return routes, nil
}

// subscribeRoutes calls notify for each change of a route or an interface
// until ctx ends.
func subscribeRoutes(ctx context.Context, notify func()) error {
	routes, err := winipcfg.RegisterRouteChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPforwardRow2) { notify() })
	if err != nil {
		return err
	}
	interfaces, err := winipcfg.RegisterInterfaceChangeCallback(func(winipcfg.MibNotificationType, *winipcfg.MibIPInterfaceRow) { notify() })
	if err != nil {
		routes.Unregister()
		return err
	}
	context.AfterFunc(ctx, func() {
		routes.Unregister()
		interfaces.Unregister()
	})
	return nil
}

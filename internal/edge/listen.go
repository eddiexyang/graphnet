package edge

import (
	"context"
	"net"
	"strconv"

	"github.com/eddiexyang/graphnet/internal/carrier"
)

// TCP and UDP have separate ephemeral-port allocators. A randomly selected TCP
// port may already belong to a UDP listener. Retry the pair, releasing each
// failed TCP reservation; never change an explicitly requested port.
func listenTransports(ctx context.Context, host string, port uint16, listenTCP func(context.Context, string) (*carrier.TCP, error)) (*carrier.TCP, *carrier.UDP, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		tcp, err := listenTCP(ctx, net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			return nil, nil, err
		}
		udp, err := carrier.ListenUDP(ctx, tcp.Addr().String())
		if err == nil {
			return tcp, udp, nil
		}
		tcp.Close()
		if port != 0 || attempt >= 7 || !addressInUse(err) {
			return nil, nil, err
		}
	}
}

package edge

import (
	"context"
	"crypto/ed25519"
	"net"
	"strconv"

	"github.com/eddiexyang/graphnet/internal/carrier"
)

// TCP and UDP have separate ephemeral-port allocators. A randomly selected TCP
// port may already belong to a UDP listener. Retry the pair, releasing each
// failed TCP reservation; never change an explicitly requested port.
func listenTransports(ctx context.Context, identity ed25519.PrivateKey, host string, port uint16, listenTCP func(context.Context, string) (*carrier.TCP, error), quicOpts ...carrier.QUICOptions) (*carrier.TCP, *carrier.UDP, *carrier.QUICHub, error) {
	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		tcp, err := listenTCP(ctx, net.JoinHostPort(host, strconv.Itoa(int(port))))
		if err != nil {
			return nil, nil, nil, err
		}
		udp, err := carrier.ListenUDP(ctx, tcp.Addr().String())
		if err == nil {
			udp.EnableHeaderProtection(identity.Public().(ed25519.PublicKey))
			quic, err := udp.EnableQUIC(identity, quicOpts...)
			if err != nil {
				udp.Close()
				tcp.Close()
				return nil, nil, nil, err
			}
			return tcp, udp, quic, nil
		}
		tcp.Close()
		if port != 0 || attempt >= 7 || !addressInUse(err) {
			return nil, nil, nil, err
		}
	}
}

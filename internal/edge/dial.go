package edge

import (
	"context"
	"crypto/ed25519"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync/atomic"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
)

// dial connects to candidate and registers the Link; handshaking is set once
// the carrier connected.
func (g *Edge) dial(ctx context.Context, candidate link.Candidate, handshaking *atomic.Bool) error {
	channel, offered, err := g.connect(ctx, candidate, handshaking)
	if err != nil {
		if handshaking.Load() {
			cfg := g.policy.Load()
			reason := failRefused
			if errors.Is(err, context.DeadlineExceeded) {
				reason = failTimeout
			}
			g.manager.handshakeFailed(reason, cfg.network, cfg.peer.Edge.ID, candidate.Endpoint.Transport)
		}
		return err
	}
	g.register(channel, candidate, offered)
	return nil
}

func (g *Edge) connect(ctx context.Context, candidate link.Candidate, handshaking *atomic.Bool) (*link.NoiseChannel, linkCaps, error) {
	if err := candidate.Endpoint.Validate(); err != nil {
		return nil, linkCaps{}, err
	}
	parsed, err := url.Parse(candidate.Endpoint.URL)
	if err != nil {
		return nil, linkCaps{}, err
	}
	target, err := candidate.DialTarget()
	if err != nil {
		return nil, linkCaps{}, err
	}
	address, err := carrier.DialAddress(parsed, candidate.Family, target)
	if err != nil {
		return nil, linkCaps{}, err
	}
	cfg := g.policy.Load()
	local := g.manager.identity.Public().(ed25519.PublicKey)
	var raw carrier.Conn
	if candidate.Endpoint.Transport == model.TCP && candidate.Method == link.Punch {
		conn, err := g.manager.dialTCPPunch(ctx, candidate, cfg.peer.PublicKey)
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	} else if candidate.Endpoint.Transport == model.TCP {
		dialer := net.Dialer{}
		conn, err := carrier.DialTCP(ctx, &dialer, "tcp"+strconv.Itoa(candidate.Family), address)
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw, err = carrier.NewStream(conn, false).Open(link.StreamIndex(local, cfg.peer.PublicKey))
		if err != nil {
			conn.Close()
			return nil, linkCaps{}, err
		}
	} else if candidate.Endpoint.Transport == model.WS || candidate.Endpoint.Transport == model.WSS {
		conn, err := carrier.DialWebSocketAt(ctx, parsed, candidate.Family, target, link.StreamIndex(local, cfg.peer.PublicKey))
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	} else if candidate.Endpoint.Transport == model.QUIC {
		// QUIC connects and handshakes in one.
		handshaking.Store(true)
		conn, err := g.manager.quic.DialAt(ctx, parsed, candidate.Family, target, carrier.QUICDial{Peer: cfg.peer.PublicKey, Suite: noiseSuite(cfg.cipher), KEX: noiseKEX(cfg.keyExchange), MTU: cfg.mtu})
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	} else {
		if !target.IsValid() {
			target, err = netip.ParseAddr(parsed.Hostname())
		}
		if err != nil || !target.IsValid() {
			return nil, linkCaps{}, errors.New("unresolved UDP candidate")
		}
		port, err := strconv.ParseUint(parsed.Port(), 10, 16)
		if err != nil {
			return nil, linkCaps{}, err
		}
		if candidate.Port != 0 {
			port = uint64(candidate.Port)
		}
		conn, err := g.manager.udp.Dial(netip.AddrPortFrom(target, uint16(port)))
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	}
	handshaking.Store(true)
	var channel *link.NoiseChannel
	if q, ok := raw.(*carrier.QUIC); ok {
		channel = link.QUICChannel(q)
	} else if channel, err = link.DialChannel(ctx, raw, link.DialConfig{Identity: g.manager.identity, Peer: cfg.peer.PublicKey, Suite: noiseSuite(cfg.cipher), KEX: noiseKEX(cfg.keyExchange), Carrier: noiseCarrier(candidate.Endpoint.Transport)}); err != nil {
		return nil, linkCaps{}, err
	}
	streams := g.manager.streamsEnabled() && streamTransport(candidate.Endpoint.Transport)
	offered := linkCaps{pathExchange: true, streams: streams, quicStreams: streams && candidate.Endpoint.Transport == model.QUIC, resume: g.manager.resumeEnabled(), windows: streams && g.manager.resumeEnabled(), linkState: g.manager.linkStateEnabled(), sizeProbe: streamTransport(candidate.Endpoint.Transport)}
	heartbeat, _ := linkTiming(cfg.failover, offered)
	confirmed, err := exchangeHello(ctx, channel, hello(cfg, candidate, offered, heartbeat), candidate.Endpoint.Transport == model.UDP)
	if err != nil {
		channel.Close()
		return nil, linkCaps{}, err
	}
	if confirmed.bits()&^offered.bits() != 0 {
		channel.Close()
		return nil, linkCaps{}, errors.New("peer confirmed a capability not offered")
	}
	confirmed.heartbeat = heartbeat
	return channel, confirmed, nil
}

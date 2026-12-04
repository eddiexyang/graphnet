package edge

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
)

type introduction struct {
	Candidate    string `json:"candidate"`
	Target       string `json:"target,omitempty"`
	Endpoint     string `json:"endpoint"`
	Scope        string `json:"scope,omitempty"`
	PathExchange bool   `json:"path_exchange,omitempty"`
	// TCPStreams offers byte streams on this Link. The acceptor confirms in band.
	TCPStreams bool `json:"tcp_streams,omitempty"`
	// QUICStreams offers native per-hop QUIC substreams on a QUIC Link.
	QUICStreams bool `json:"qs,omitempty"`
	// LinkState offers link-state advertisements on this Link.
	LinkState bool `json:"link_state,omitempty"`
	// SizeProbe offers full-size probes before the Link carries traffic.
	SizeProbe bool `json:"size_probe,omitempty"`
	// TCPResume offers resumable TCP sessions, on streams or a carrier TCP.
	TCPResume bool `json:"resume,omitempty"`
	// Windows offers stream windows that follow the kernel's receive buffer.
	Windows bool `json:"windows,omitempty"`
	// Heartbeat is the dialer's heartbeat in milliseconds; the acceptor's
	// timeout covers three of them.
	Heartbeat uint32 `json:"heartbeat_ms,omitempty"`
}

// maxIntroduction is the limit every Agent version enforces on receipt.
const maxIntroduction = 256

func receiveIntroduction(ctx context.Context, channel *link.NoiseChannel) (introduction, error) {
	raw, err := channel.Receive(ctx)
	if err != nil {
		return introduction{}, err
	}
	var intro introduction
	if len(raw) < 2 || len(raw) > maxIntroduction || raw[0] != 0 {
		return intro, errors.New("missing link introduction")
	}
	if err := json.Unmarshal(raw[1:], &intro); err != nil {
		return intro, err
	}
	if len(intro.Candidate) != 32 || len(intro.Endpoint) != 32 || (intro.Scope != "" && len(intro.Scope) != 32) {
		return intro, errors.New("invalid candidate identity")
	}
	return intro, nil
}
func (g *Edge) dial(ctx context.Context, candidate link.Candidate) error {
	channel, offered, err := g.connect(ctx, candidate)
	if err != nil {
		return err
	}
	g.register(channel, candidate, false, offered)
	return nil
}

func (g *Edge) connect(ctx context.Context, candidate link.Candidate) (*link.NoiseChannel, linkCaps, error) {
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
	var raw carrier.Conn
	if candidate.Endpoint.Transport == model.TCP && candidate.Method == link.Punch {
		conn, err := g.manager.dialTCPPunch(ctx, candidate, g.policy.Load().peer.PublicKey)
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
		raw = carrier.NewStream(conn)
	} else if candidate.Endpoint.Transport == model.WS || candidate.Endpoint.Transport == model.WSS {
		conn, err := carrier.DialWebSocketAt(ctx, parsed, candidate.Family, g.policy.Load().peer.PublicKey, g.manager.wsRoots, target)
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	} else if candidate.Endpoint.Transport == model.QUIC {
		conn, err := g.manager.quic.DialAt(ctx, parsed, candidate.Family, g.policy.Load().peer.PublicKey, target)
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
	channel, err := link.DialChannel(ctx, raw, g.manager.noiseConfig(g.policy.Load(), candidate.Endpoint.Transport))
	if err != nil {
		return nil, linkCaps{}, err
	}
	streams := g.manager.streamsEnabled() && streamTransport(candidate.Endpoint.Transport)
	quicStreams := streams && candidate.Endpoint.Transport == model.QUIC
	offered := linkCaps{streams: streams, quicStreams: quicStreams, resume: g.manager.resumeEnabled(), windows: streams && g.manager.resumeEnabled(), linkState: g.manager.linkStateEnabled(), sizeProbe: streamTransport(candidate.Endpoint.Transport)}
	heartbeat, _ := linkTiming(g.policy.Load().detection, offered)
	intro := introduction{Candidate: candidate.ID, Endpoint: endpointFingerprint(candidate.Endpoint), Scope: link.ScopeIdentity(candidate.Scope), PathExchange: true, TCPStreams: offered.streams, QUICStreams: offered.quicStreams, LinkState: offered.linkState, SizeProbe: offered.sizeProbe, TCPResume: offered.resume, Windows: offered.windows, Heartbeat: uint32(heartbeat.Milliseconds())}
	if candidate.Target.IsValid() {
		intro.Target = candidate.Target.String()
	}
	encoded, _ := json.Marshal(intro)
	if offered.windows && len(encoded)+1 > maxIntroduction {
		// The newest capability gives way first: its streams then keep fixed
		// windows.
		offered.windows, intro.Windows = false, false
		encoded, _ = json.Marshal(intro)
	}
	if offered.sizeProbe && len(encoded)+1 > maxIntroduction {
		// Older acceptors reject a longer introduction; this Link goes unprobed.
		offered.sizeProbe, intro.SizeProbe = false, false
		encoded, _ = json.Marshal(intro)
	}
	if intro.Heartbeat != 0 && len(encoded)+1 > maxIntroduction {
		// The acceptor then allows the heartbeat of older dialers.
		intro.Heartbeat = 0
		encoded, _ = json.Marshal(intro)
	}
	if offered.resume && len(encoded)+1 > maxIntroduction {
		// Its streams then carry only connections without sessions.
		offered.resume, intro.TCPResume = false, false
		encoded, _ = json.Marshal(intro)
	}
	if offered.quicStreams && len(encoded)+1 > maxIntroduction {
		offered.quicStreams, intro.QUICStreams = false, false
		encoded, _ = json.Marshal(intro)
	}
	if err := channel.Send(ctx, append([]byte{0}, encoded...)); err != nil {
		channel.Close()
		return nil, linkCaps{}, err
	}
	offered.heartbeat = legacyHeartbeat
	if intro.Heartbeat != 0 {
		offered.heartbeat = time.Duration(intro.Heartbeat) * time.Millisecond
	}
	return channel, offered, nil
}

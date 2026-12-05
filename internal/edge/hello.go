package edge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"time"

	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/noise"
	"github.com/eddiexyang/graphnet/internal/wire"
)

const helloRetransmit = 250 * time.Millisecond

// noiseCarrier is the carrier a handshake names; WS and WSS look the same at
// the listener.
func noiseCarrier(t model.Transport) noise.Carrier {
	switch t {
	case model.UDP:
		return noise.UDP
	case model.TCP:
		return noise.TCP
	case model.QUIC:
		return noise.QUIC
	default:
		return noise.WS
	}
}

func noiseSuite(c model.CipherSuite) noise.Suite {
	switch c {
	case model.ChaCha20Poly1305:
		return noise.ChaChaPoly
	case model.AES256GCM:
		return noise.AESGCM
	default:
		return noise.AES128GCM
	}
}

func noiseKEX(k model.KeyExchange) noise.KEX {
	switch k.Effective() {
	case model.KEXX25519MLKEM768:
		return noise.X25519MLKEM768
	case model.KEXX25519MLKEM1024:
		return noise.X25519MLKEM1024
	case model.KEXMLKEM768:
		return noise.MLKEM768
	case model.KEXMLKEM1024:
		return noise.MLKEM1024
	default:
		return noise.X25519
	}
}

func (c linkCaps) bits() uint16 {
	var bits uint16
	for flag, on := range map[uint16]bool{wire.CapPathExchange: c.pathExchange, wire.CapStreams: c.streams, wire.CapQUICStreams: c.quicStreams, wire.CapLinkState: c.linkState, wire.CapSizeProbe: c.sizeProbe, wire.CapResume: c.resume, wire.CapWindows: c.windows} {
		if on {
			bits |= flag
		}
	}
	return bits
}

func capsOf(bits uint16) linkCaps {
	return linkCaps{pathExchange: bits&wire.CapPathExchange != 0, streams: bits&wire.CapStreams != 0, quicStreams: bits&wire.CapQUICStreams != 0, linkState: bits&wire.CapLinkState != 0, sizeProbe: bits&wire.CapSizeProbe != 0, resume: bits&wire.CapResume != 0, windows: bits&wire.CapWindows != 0}
}

// wireID is a 32-digit hexadecimal identity as 16 bytes.
func wireID(id string) [16]byte {
	var out [16]byte
	hex.Decode(out[:], []byte(id))
	return out
}

// hello is what the dialer states about candidate in its HELLO.
func hello(cfg *policy, candidate link.Candidate, offered linkCaps, heartbeat time.Duration) []byte {
	h := wire.Hello{
		Network:     cfg.network.Wire(),
		Edge:        cfg.peer.Edge.ID.Wire(),
		Candidate:   wireID(candidate.ID),
		Endpoint:    endpointFingerprint(candidate.Endpoint),
		Caps:        offered.bits(),
		HeartbeatMS: uint32(heartbeat.Milliseconds()),
	}
	if scope := link.ScopeIdentity(candidate.Scope); scope != "" {
		h.Scope = wireID(scope)
	}
	if candidate.Target.IsValid() {
		h.Target = candidate.Target.Unmap().AsSlice()
	}
	return wire.AppendHello(nil, h)
}

// exchangeHello sends HELLO and returns the capabilities HELLO_ACK
// confirms. On UDP it sends HELLO again until HELLO_ACK arrives.
func exchangeHello(ctx context.Context, channel *link.NoiseChannel, raw []byte, udp bool) (linkCaps, error) {
	if err := channel.Send(ctx, raw); err != nil {
		return linkCaps{}, err
	}
	for {
		readCtx, cancel := ctx, context.CancelFunc(func() {})
		if udp {
			readCtx, cancel = context.WithTimeout(ctx, helloRetransmit)
		}
		reply, err := channel.Receive(readCtx)
		cancel()
		if err != nil {
			if udp && ctx.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				if err := channel.Send(ctx, raw); err != nil {
					return linkCaps{}, err
				}
				continue
			}
			return linkCaps{}, err
		}
		bits, err := wire.ParseHelloAck(reply)
		if err != nil {
			return linkCaps{}, err
		}
		return capsOf(bits), nil
	}
}

// authorize admits a handshake from a peer this Agent shares an Edge with,
// under a key exchange one of those Edges' networks uses.
func (m *Manager) authorize(in noise.Initiation) (ed25519.PublicKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	known := false
	for _, g := range m.edges {
		cfg := g.policy.Load()
		peerX, err := noise.Ed25519PublicToX25519(cfg.peer.PublicKey)
		if err != nil || peerX != in.Peer {
			continue
		}
		if noiseKEX(cfg.keyExchange) == in.KEX {
			return bytes.Clone(cfg.peer.PublicKey), nil
		}
		known = true
	}
	if known {
		return nil, errKEXMismatch
	}
	return nil, errUnknownPeer
}

package mesh

import (
	"context"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/eddiexyang/graphnet/internal/carrier"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/eddiexyang/graphnet/internal/peer"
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

func receiveIntroduction(ctx context.Context, channel *peer.Channel) (introduction, error) {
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
func (g *group) schedule() {
	defer g.wg.Done()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		g.edge.Tick()
		g.deduplicate()
		g.retireSessions()
		g.drain()
		g.mux.maintain()
		g.maintainQUICStreams()
		cfg := g.policy.Load()
		candidates := g.candidates(cfg, true)
		if pref := g.mesh.preferredTransport; pref != "" && slices.Contains(cfg.peer.Edge.Transports, pref) {
			var prefCands []link.Candidate
			for _, c := range candidates {
				if c.Endpoint.Transport == pref {
					prefCands = append(prefCands, c)
				}
			}
			if len(prefCands) > 0 {
				g.mu.Lock()
				hasHealthyPref := false
				for _, l := range g.links {
					if l.Info().Transport == pref && l.Stats().Healthy {
						hasHealthyPref = true
						break
					}
				}
				prefPending := false
				if !hasHealthyPref {
					for _, c := range prefCands {
						st := g.attempts[c.ID]
						if st == nil || st.inflight || st.delay == 0 {
							prefPending = true
							break
						}
					}
				}
				var retireFallback []*link.Link
				if hasHealthyPref {
					for id, l := range g.links {
						if l.Info().Transport != pref {
							retireFallback = append(retireFallback, l)
							delete(g.links, id)
							delete(g.linkCandidates, id)
							delete(g.linkCaps, id)
							delete(g.draining, id)
							g.edge.Remove(id)
						}
					}
				}
				g.mu.Unlock()
				for _, l := range retireFallback {
					_ = l.Close()
				}
				if hasHealthyPref || prefPending {
					candidates = prefCands
				}
			}
		}
		valid := map[string]bool{}
		for _, candidate := range candidates {
			valid[candidate.ID] = true
		}
		g.mu.Lock()
		for id, state := range g.attempts {
			if state.candidate.Port != 0 && state.cancel != nil && !g.extensionNeededLocked(id) {
				state.cancel()
			}
			if !valid[id] && !state.inflight {
				delete(g.attempts, id)
			}
		}
		// Visit untried/least-recently-tried extension ports first. A long sweep
		// must not repeatedly revisit its first ports when their cooldown expires.
		slices.SortStableFunc(candidates, func(a, b link.Candidate) int {
			if a.Port == 0 && b.Port == 0 {
				return 0
			}
			if a.Port == 0 {
				return -1
			}
			if b.Port == 0 {
				return 1
			}
			var at, bt time.Time
			if state := g.attempts[a.ID]; state != nil {
				at = state.last
			}
			if state := g.attempts[b.ID]; state != nil {
				bt = state.last
			}
			return at.Compare(bt)
		})
		g.mu.Unlock()
		for _, candidate := range candidates {
			g.mu.Lock()
			if g.ctx.Err() != nil {
				g.mu.Unlock()
				return
			}
			connected := g.candidateConnectedLocked(candidate.ID)
			state := g.attempts[candidate.ID]
			if state == nil {
				state = &attempt{candidate: candidate}
				g.attempts[candidate.ID] = state
			}
			if connected || state.inflight || time.Now().Before(state.next) {
				g.mu.Unlock()
				continue
			}
			extended := candidate.Port != 0
			primaryPunch := !extended && candidate.Method == link.Punch
			slots := g.mesh.slots
			timeout := 12 * time.Second
			if primaryPunch {
				if g.mesh.punchSlots != nil {
					slots = g.mesh.punchSlots
				}
				if candidate.Endpoint.Transport == model.TCP {
					// Keep room for TLS + Noise handshakes after TCP SYN connect.
					timeout = 16 * time.Second
				}
			}
			if extended {
				if g.extensionStart.IsZero() {
					g.extensionStart = time.Now().Add(5 * time.Second)
				}
				if time.Now().Before(g.extensionStart) || g.extensionInflight >= 2 || !g.extensionNeededLocked(candidate.ID) {
					g.mu.Unlock()
					continue
				}
				slots = g.mesh.extensionSlots
				timeout = 4 * time.Second
			}
			select {
			case slots <- struct{}{}:
			default:
				g.mu.Unlock()
				continue
			}
			// The candidate list was built outside the lock. A configuration
			// update may have revoked it before this slot became available.
			if !g.allowsCandidateLocked(g.policy.Load(), candidate) {
				<-slots
				g.mu.Unlock()
				continue
			}
			if extended {
				if !g.mesh.allowExtensionAttempt() {
					<-slots
					g.mu.Unlock()
					continue
				}
				g.extensionInflight++
			}
			dialCtx, cancel := context.WithTimeout(g.ctx, timeout)
			state.inflight, state.candidate, state.cancel = true, candidate, cancel
			state.last = time.Now()
			g.wg.Add(1)
			g.mu.Unlock()
			go func() {
				defer cancel()
				defer g.wg.Done()
				defer func() { <-slots }()
				err := g.dial(dialCtx, candidate)
				g.mu.Lock()
				defer g.mu.Unlock()
				state.inflight, state.cancel = false, nil
				if extended {
					g.extensionInflight--
				}
				if err == nil {
					state.delay = time.Second
					state.next = time.Time{}
					return
				}
				if extended {
					// Bound repeated attempts after a failed probe.
					state.delay = 2 * time.Minute
					state.next = time.Now().Add(state.delay + time.Duration(rand.Int64N(int64(30*time.Second))))
					return
				}
				maxDelay := 30 * time.Second
				if primaryPunch && !g.hasHealthyLinkLocked() {
					// Keep NAT pinholes warm and overlap dial windows while disconnected.
					maxDelay = 2 * time.Second
				}
				state.delay = min(max(time.Second, state.delay*2), maxDelay)
				state.next = time.Now().Add(state.delay/2 + time.Duration(rand.Int64N(int64(state.delay/2)+1)))
			}()
		}
		select {
		case <-g.ctx.Done():
			return
		case <-g.wake:
		case <-ticker.C:
		}
	}
}
func (g *group) dial(ctx context.Context, candidate link.Candidate) error {
	channel, offered, err := g.connect(ctx, candidate)
	if err != nil {
		return err
	}
	g.register(channel, candidate, false, offered)
	return nil
}

func (g *group) connect(ctx context.Context, candidate link.Candidate) (*peer.Channel, linkCaps, error) {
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
		conn, err := g.mesh.dialTCPPunch(ctx, candidate, g.policy.Load().peer.PublicKey)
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
		conn, err := carrier.DialWebSocketAt(ctx, parsed, candidate.Family, g.policy.Load().peer.PublicKey, g.mesh.wsRoots, target)
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	} else if candidate.Endpoint.Transport == model.QUIC {
		conn, err := g.mesh.quic.DialAt(ctx, parsed, candidate.Family, g.policy.Load().peer.PublicKey, target)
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
		conn, err := g.mesh.udp.Dial(netip.AddrPortFrom(target, uint16(port)))
		if err != nil {
			return nil, linkCaps{}, err
		}
		raw = conn
	}
	channel, err := peer.Dial(ctx, raw, g.mesh.secure(g.policy.Load(), candidate.Endpoint.Transport))
	if err != nil {
		return nil, linkCaps{}, err
	}
	streams := g.mesh.streamsEnabled() && streamTransport(candidate.Endpoint.Transport)
	quicStreams := streams && candidate.Endpoint.Transport == model.QUIC
	offered := linkCaps{streams: streams, quicStreams: quicStreams, resume: g.mesh.resumeEnabled(), windows: streams && g.mesh.resumeEnabled(), linkState: g.mesh.linkStateEnabled(), sizeProbe: streamTransport(candidate.Endpoint.Transport)}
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

// Retire only older sessions with a healthy replacement for the same candidate,
// after both endpoints have finished selecting their current common Link.
func (g *group) retireSessions() {
	g.mu.Lock()
	newest := map[string]*link.Link{}
	for _, l := range g.links {
		candidate := l.Info().CandidateID
		if l.Healthy() && (newest[candidate] == nil || l.Created().After(newest[candidate].Created())) {
			newest[candidate] = l
		}
	}
	retire := []*link.Link{}
	for _, l := range g.links {
		if g.retiring[l.ID()] != nil {
			continue // Let the acknowledged duplicate-retirement protocol finish.
		}
		replacement := newest[l.Info().CandidateID]
		if replacement == nil || !l.RenewalDue() || !l.Created().Before(replacement.Created()) || !g.edge.CanRetire(l.ID()) {
			continue
		}
		oldPath, oldKnown := l.Path()
		newPath, newKnown := replacement.Path()
		if oldKnown && (!newKnown || oldPath == newPath) {
			// On both endpoints, wait for address exchange and coordinated
			// retirement to transfer every alias before dropping this keeper.
			continue
		}
		retire = append(retire, l)
	}
	g.mu.Unlock()
	for _, l := range retire {
		l.Close()
	}
}

// Called under g.mu. Preserve renewal of an established extended candidate,
// but stop searching other ports as soon as any path on this edge is healthy.
func (g *group) extensionNeededLocked(id string) bool {
	healthy := false
	for _, l := range g.links {
		if l.Healthy() {
			if l.Info().CandidateID == id {
				return true
			}
			healthy = true
		}
	}
	return !healthy
}

// Separate from normal dial slots: unavailable ordinary candidates must not
// prevent the extension from running, and scanning must not starve direct dials.
func (m *Mesh) allowExtensionAttempt() bool {
	m.extensionMu.Lock()
	defer m.extensionMu.Unlock()
	now := time.Now()
	if now.Before(m.extensionNext) {
		return false
	}
	m.extensionNext = now.Add(500 * time.Millisecond)
	return true
}

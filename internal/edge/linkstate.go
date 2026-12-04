package edge

import (
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
)

// LinkStateHandler receives advertisements by network and authenticated peer
// node. Receive must not retain raw.
type LinkStateHandler struct {
	Ready   func(network, peer model.ID)
	Receive func(network, peer model.ID, raw []byte)
	// LinkFailed is called when a Link turns unhealthy or stops; it must not block.
	LinkFailed func()
}

// EnableLinkState is called before this Manager is published to the dataplane.
func (m *Manager) EnableLinkState(h LinkStateHandler) {
	m.linkState.Store(&h)
}

func (m *Manager) linkStateEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.linkState.Load() != nil && !m.closed
}

// linkStateHandler must not take m.mu: Edges call it while holding their own
// lock, and Manager.Apply takes Edge locks while holding m.mu.
func (m *Manager) linkStateHandler() *LinkStateHandler {
	return m.linkState.Load()
}

// LinkStateReady may run while the Edge lock is held during registration,
// so the handler (which sends its database) runs on its own goroutine.
func (g *Edge) LinkStateReady(*link.Link) {
	h := g.manager.linkStateHandler()
	if h == nil {
		return
	}
	cfg := g.policy.Load()
	go h.Ready(cfg.network, cfg.peer.Node.ID)
}

func (g *Edge) ReceiveLinkState(_ *link.Link, raw []byte) {
	if h := g.manager.linkStateHandler(); h != nil {
		cfg := g.policy.Load()
		h.Receive(cfg.network, cfg.peer.Node.ID, raw)
	}
}

// SendLinkState queues an advertisement on the peer's best healthy Link or
// its selected unhealthy Link. It reports false when neither carries LSAs.
func (m *Manager) SendLinkState(network, peer model.ID, raw []byte) bool {
	m.mu.Lock()
	g := m.edges[key{network, peer}]
	m.mu.Unlock()
	if g == nil {
		return false
	}
	g.mu.Lock()
	var best *link.Link
	for _, l := range g.links {
		if !l.LinkStateReady() || !l.Healthy() {
			continue
		}
		if best == nil || l.Stats().RTTMillis < best.Stats().RTTMillis {
			best = l
		}
	}
	if best == nil {
		if active := g.selector.Active(); active != nil && active.LinkStateReady() {
			best = active
		}
	}
	g.mu.Unlock()
	return best != nil && best.SendLinkState(raw)
}

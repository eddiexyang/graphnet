package edge

import (
	"context"
	"time"

	"github.com/eddiexyang/graphnet/internal/hop"
	"github.com/eddiexyang/graphnet/internal/link"
	"github.com/eddiexyang/graphnet/internal/model"
)

type StreamHandler func(context.Context, model.ID, model.ID, hop.Hop)

// EnableStreams is called before this Manager is published to the dataplane.
func (m *Manager) EnableStreams(handler StreamHandler) {
	m.mu.Lock()
	m.streamHandler = handler
	m.mu.Unlock()
}

// DisableResume offers and confirms no resume capability, so streams cross
// this Manager's Links without TCP sessions. It is called before this
// Manager is published to the dataplane.
func (m *Manager) DisableResume() {
	m.mu.Lock()
	m.noResume = true
	m.mu.Unlock()
}

func (m *Manager) resumeEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.streamHandler != nil && !m.noResume
}

func (m *Manager) streamsEnabled() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.streamHandler != nil
}

// Streams need ordered, reliable delivery from the Link's transport.
func streamTransport(t model.Transport) bool {
	return t == model.TCP || t == model.QUIC || t == model.WS || t == model.WSS
}

// AwaitStreams waits until the Edge to remote can carry a new stream: while
// its streams move between Links they have none for a moment. It fails with
// link.ErrUnavailable at once when the Edge has no Link.
func (m *Manager) AwaitStreams(ctx context.Context, network, remote model.ID) error {
	m.mu.Lock()
	g := m.edges[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		return link.ErrUnavailable
	}
	for g.quicStreamLink() == nil && !g.mux.Available() {
		if !g.hasLink() {
			return link.ErrUnavailable
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Millisecond):
		}
	}
	return nil
}

func (g *Edge) hasLink() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return len(g.links) > 0
}

// ResumeAvailable reports whether a stream to remote can carry a resumable TCP
// session: both Agents support them.
func (m *Manager) ResumeAvailable(network, remote model.ID) bool {
	m.mu.Lock()
	g := m.edges[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		return false
	}
	if l := g.quicStreamLink(); l != nil {
		return l.Resume()
	}
	return g.mux.Resumable()
}

// OpenStream starts a stream on the Edge's current Link. It sends nothing until
// the caller writes, and never dials, handshakes or probes candidates.
func (m *Manager) OpenStream(ctx context.Context, network, remote model.ID) (hop.Hop, error) {
	m.mu.Lock()
	g := m.edges[key{network, remote}]
	m.mu.Unlock()
	if g == nil {
		return nil, link.ErrUnavailable
	}
	if l := g.quicStreamLink(); l != nil {
		return g.openQUICStream(ctx, l)
	}
	return g.mux.Open(ctx)
}

func (m *Manager) acceptMuxStream(g *Edge, s *muxStream) {
	m.acceptConnStream(g, s)
}

func (m *Manager) acceptConnStream(g *Edge, s hop.Hop) {
	m.mu.Lock()
	handler := m.streamHandler
	if handler == nil || m.closed {
		m.mu.Unlock()
		s.Abort()
		return
	}
	m.wg.Add(1)
	m.mu.Unlock()
	go func() {
		defer m.wg.Done()
		defer s.Close()
		cfg := g.policy.Load()
		handler(g.ctx, cfg.network, cfg.peer.Node.ID, s)
	}()
}

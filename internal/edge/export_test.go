package edge

// RenewLinksForTest marks every Link of m due for renewal on this end only,
// as an end that renews when its peer does not.
func (m *Manager) RenewLinksForTest() {
	m.mu.Lock()
	edges := make([]*Edge, 0, len(m.edges))
	for _, g := range m.edges {
		edges = append(edges, g)
	}
	m.mu.Unlock()
	for _, g := range edges {
		g.mu.Lock()
		for _, l := range g.links {
			l.Renew()
		}
		g.mu.Unlock()
	}
}

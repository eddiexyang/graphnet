package control

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/eddiexyang/graphnet/internal/model"
)

const linkMeterTTL = 10 * time.Minute

// LinkMetricKey identifies an agent's cumulative link counters within a
// configured network, edge, and transport.
type LinkMetricKey struct {
	NetworkID model.ID
	EdgeID    model.ID
	Transport model.Transport
}

// LinkTotals holds monotonically increasing totals aggregated across link
// lifetimes for one LinkMetricKey.
type LinkTotals struct {
	RXBytes   uint64
	TXBytes   uint64
	Dropped   uint64
	MTUErrors uint64
	// TCP marks totals that include Links on kernel TCP connections, which
	// TCPCounters count. Agents that do not report them leave both unset.
	TCP         bool
	TCPCounters model.TCPCounters
}

// EdgeInfo describes an enabled configured edge and the agents owning its ends.
type EdgeInfo struct {
	NetworkID   model.ID
	NetworkName string
	EdgeID      model.ID
	AgentA      model.ID
	AgentB      model.ID
}

// AgentMetrics is a consistent snapshot of one configured agent's status and
// cumulative controller-side counters.
type AgentMetrics struct {
	ID                model.ID
	Name              string
	Status            model.AgentStatus
	LinkTotals        map[LinkMetricKey]LinkTotals
	Events            map[string]uint64
	Counters          map[string]uint64
	LinkStateCounters map[string]uint64
}

// MetricsSnapshot is the read-only controller telemetry view consumed by
// Prometheus exporters without coupling control to any metrics SDK.
type MetricsSnapshot struct {
	Version      string
	HasCluster   bool
	IsLeader     bool
	ReportErrors uint64
	Agents       []AgentMetrics
	Edges        []EdgeInfo
}

type linkMeter struct {
	rx        uint64
	tx        uint64
	dropped   uint64
	mtuErrors uint64
	seen      time.Time
}

type agentMeter struct {
	initialized    bool
	hasMark        bool
	hasEventMark   bool
	markAt         time.Time
	markSeq        uint64
	links          map[string]*linkMeter
	linkTotals     map[LinkMetricKey]LinkTotals
	events         map[string]uint64
	prevCounters   map[string]uint64
	counters       map[string]uint64
	prevLSCounters map[string]uint64
	lsCounters     map[string]uint64
}

func newAgentMeter() *agentMeter {
	return &agentMeter{
		links:          map[string]*linkMeter{},
		linkTotals:     map[LinkMetricKey]LinkTotals{},
		events:         map[string]uint64{},
		prevCounters:   map[string]uint64{},
		counters:       map[string]uint64{},
		prevLSCounters: map[string]uint64{},
		lsCounters:     map[string]uint64{},
	}
}

func counterDelta(prev, cur uint64) uint64 {
	if cur >= prev {
		return cur - prev
	}
	return cur
}

func eventAfter(e model.AgentEvent, markAt time.Time, markSeq uint64) bool {
	return e.At.After(markAt) || (e.At.Equal(markAt) && e.Seq > markSeq)
}

func normalizeEventKind(kind string) string {
	switch kind {
	case model.EventLinkUp,
		model.EventLinkDown,
		model.EventLinkSelected,
		model.EventLinkDeselected,
		model.EventLinkHeld,
		model.EventLinkRecovered,
		model.EventEdgeDamped,
		model.EventMTUError,
		model.EventHandshakeFailed,
		model.EventRoutes,
		model.EventRoutingLoop:
		return kind
	default:
		return "other"
	}
}

var meteredAgentCounters = map[string]bool{
	"session_hop_failures":             true,
	"session_rebuilds":                 true,
	"session_replay_requests":          true,
	"session_gone":                     true,
	"session_route_resets":             true,
	"session_exit_resets":              true,
	"mux_resent_frames":                true,
	"relay_forwarded_bytes":            true,
	"relay_copied_bytes":               true,
	"mtu_dropped":                      true,
	"tcp_access_refused_remote":        true,
	"tcp_access_refused_local":         true,
	"peer_packets_dropped_network":     true,
	"peer_packets_dropped_peer":        true,
	"peer_packets_dropped_source":      true,
	"peer_packets_dropped_destination": true,
	"peer_packets_dropped_unreachable": true,
	"peer_packets_dropped_hop_limit":   true,
	"peer_packets_dropped_loop":        true,
	"peer_packets_dropped_other":       true,
	"handshake_failed_unknown_peer":    true,
	"handshake_failed_kex_mismatch":    true,
	"handshake_failed_suite_mismatch":  true,
	"handshake_failed_hello_rejected":  true,
	"handshake_failed_replay":          true,
	"handshake_failed_timeout":         true,
	"handshake_failed_refused":         true,
	"handshake_failed_undecryptable":   true,
}

var meteredLinkStateCounters = map[string]bool{
	"spf_runs":           true,
	"route_apply_errors": true,
}

// recordMetricsLocked updates monotonic link, event, and agent counters from a
// validated full report. Caller holds s.mu.
func (s *Server) recordMetricsLocked(id model.ID, report model.AgentReport, now time.Time) {
	if !s.metricsEnabled {
		return
	}
	if report.Telemetry != nil {
		// The process owns these totals. Re-baselining them here loses the
		// first interval after every controller restart.
		delete(s.meters, id)
		return
	}
	m := s.meters[id]
	if m == nil {
		m = newAgentMeter()
		s.meters[id] = m
	}

	// Link counters: first report establishes per-LinkID baselines without
	// accumulating; subsequent reports add deltas for known LinkIDs (treating
	// decreases as resets) and full values for newly seen LinkIDs.
	for _, l := range report.Links {
		if l.LinkID == "" || strings.HasPrefix(l.LinkID, "attempt:") {
			continue
		}
		mtuErrs := l.MTUErrors.Total()
		if !m.initialized {
			m.links[l.LinkID] = &linkMeter{
				rx:        l.RXBytes,
				tx:        l.TXBytes,
				dropped:   l.Dropped,
				mtuErrors: mtuErrs,
				seen:      now,
			}
			continue
		}
		key := LinkMetricKey{NetworkID: l.NetworkID, EdgeID: l.EdgeID, Transport: l.Transport}
		totals := m.linkTotals[key]
		if prev, ok := m.links[l.LinkID]; ok {
			totals.RXBytes += counterDelta(prev.rx, l.RXBytes)
			totals.TXBytes += counterDelta(prev.tx, l.TXBytes)
			totals.Dropped += counterDelta(prev.dropped, l.Dropped)
			totals.MTUErrors += counterDelta(prev.mtuErrors, mtuErrs)
			prev.rx, prev.tx, prev.dropped, prev.mtuErrors, prev.seen = l.RXBytes, l.TXBytes, l.Dropped, mtuErrs, now
		} else {
			totals.RXBytes += l.RXBytes
			totals.TXBytes += l.TXBytes
			totals.Dropped += l.Dropped
			totals.MTUErrors += mtuErrs
			m.links[l.LinkID] = &linkMeter{
				rx:        l.RXBytes,
				tx:        l.TXBytes,
				dropped:   l.Dropped,
				mtuErrors: mtuErrs,
				seen:      now,
			}
		}
		m.linkTotals[key] = totals
	}
	for linkID, lm := range m.links {
		if now.Sub(lm.seen) > linkMeterTTL {
			delete(m.links, linkID)
		}
	}

	// Event counters: first report advances the (markAt, markSeq) high-water
	// mark without counting; subsequent reports count events strictly after it.
	if !m.hasMark {
		for _, e := range report.Events {
			if !m.hasEventMark || eventAfter(e, m.markAt, m.markSeq) {
				m.markAt, m.markSeq, m.hasEventMark = e.At, e.Seq, true
			}
		}
		m.hasMark = true
	} else {
		for _, e := range report.Events {
			if !m.hasEventMark || eventAfter(e, m.markAt, m.markSeq) {
				m.markAt, m.markSeq, m.hasEventMark = e.At, e.Seq, true
				m.events[normalizeEventKind(e.Kind)]++
			}
		}
	}

	// Agent data-plane counters (monotonic, whitelisted).
	for k, v := range report.Counters {
		if _, _, loop := model.ParseLoopCounter(k); !meteredAgentCounters[k] && !loop {
			continue
		}
		if !m.initialized {
			m.prevCounters[k] = v
			continue
		}
		m.counters[k] += counterDelta(m.prevCounters[k], v)
		m.prevCounters[k] = v
	}

	// Link-state counters (monotonic, whitelisted).
	if report.LinkState != nil {
		for k, v := range report.LinkState.Counters {
			if !meteredLinkStateCounters[k] {
				continue
			}
			if !m.initialized {
				m.prevLSCounters[k] = v
				continue
			}
			m.lsCounters[k] += counterDelta(m.prevLSCounters[k], v)
			m.prevLSCounters[k] = v
		}
	}

	m.initialized = true
}

// Metrics returns a consistent read-only snapshot of configured topology,
// agent telemetry, cluster leadership, and cumulative controller counters.
func (s *Server) Metrics() (MetricsSnapshot, error) {
	snap := MetricsSnapshot{Version: s.version}
	state, err := s.db.Read()
	if err != nil {
		return snap, err
	}
	statuses := s.telemetry(state)

	if cluster := s.cluster; cluster != nil {
		snap.HasCluster = true
		if cluster.Raft != nil {
			_, leaderID := cluster.Raft.LeaderWithID()
			snap.IsLeader = string(leaderID) == string(cluster.Identity.ID)
		}
	}

	validAgents := make(map[model.ID]string, len(state.Agents))
	for _, a := range state.Agents {
		validAgents[a.ID] = a.Name
	}

	allowedLinks := map[model.ID]map[LinkMetricKey]bool{}
	var edges []EdgeInfo
	for _, n := range state.Networks {
		nodeToAgent := make(map[model.ID]model.ID, len(n.Nodes))
		for _, node := range n.Nodes {
			nodeToAgent[node.ID] = node.AgentID
		}
		for _, edge := range n.EffectiveEdges() {
			if !edge.Enabled {
				continue
			}
			agentA, agentB := nodeToAgent[edge.A], nodeToAgent[edge.B]
			edges = append(edges, EdgeInfo{
				NetworkID:   n.ID,
				NetworkName: n.Name,
				EdgeID:      edge.ID,
				AgentA:      agentA,
				AgentB:      agentB,
			})
			for _, aid := range []model.ID{agentA, agentB} {
				if allowedLinks[aid] == nil {
					allowedLinks[aid] = map[LinkMetricKey]bool{}
				}
				for _, tr := range edge.Transports {
					allowedLinks[aid][LinkMetricKey{NetworkID: n.ID, EdgeID: edge.ID, Transport: tr}] = true
				}
			}
		}
	}
	snap.Edges = edges

	s.mu.Lock()
	for aid := range s.meters {
		if _, ok := validAgents[aid]; !ok {
			delete(s.meters, aid)
		}
	}
	snap.ReportErrors = s.reportErrors.Load()
	agents := make([]AgentMetrics, 0, len(statuses))
	for _, st := range statuses {
		am := AgentMetrics{
			ID:     st.AgentID,
			Name:   validAgents[st.AgentID],
			Status: st,
		}
		// Copy Counters map if present so callers cannot race on shared map state.
		if len(st.Counters) > 0 {
			am.Status.Counters = maps.Clone(st.Counters)
		}
		if st.LinkState != nil && len(st.LinkState.Counters) > 0 {
			ls := *st.LinkState
			ls.Counters = maps.Clone(st.LinkState.Counters)
			am.Status.LinkState = &ls
		}
		if st.Telemetry != nil {
			if st.Connected && time.Since(st.ReportedAt) < 45*time.Second {
				loadProcessMetrics(&am, allowedLinks[st.AgentID])
			} else {
				am.Status.Telemetry = nil
			}
		} else if m := s.meters[st.AgentID]; m != nil {
			if len(m.linkTotals) > 0 {
				allowed := allowedLinks[st.AgentID]
				totals := make(map[LinkMetricKey]LinkTotals, len(m.linkTotals))
				for k, v := range m.linkTotals {
					if allowed[k] {
						totals[k] = v
					}
				}
				if len(totals) > 0 {
					am.LinkTotals = totals
				}
			}
			if len(m.events) > 0 {
				am.Events = maps.Clone(m.events)
			}
			if len(m.counters) > 0 {
				am.Counters = maps.Clone(m.counters)
			}
			if len(m.lsCounters) > 0 {
				am.LinkStateCounters = maps.Clone(m.lsCounters)
			}
		}
		agents = append(agents, am)
	}
	s.mu.Unlock()

	slices.SortFunc(agents, func(a, b AgentMetrics) int {
		return strings.Compare(string(a.ID), string(b.ID))
	})
	snap.Agents = agents
	return snap, nil
}

func loadProcessMetrics(am *AgentMetrics, allowed map[LinkMetricKey]bool) {
	st := &am.Status
	t := *st.Telemetry
	t.Links = nil
	am.LinkTotals = make(map[LinkMetricKey]LinkTotals)
	for _, v := range st.Telemetry.Links {
		k := LinkMetricKey{NetworkID: v.NetworkID, EdgeID: v.EdgeID, Transport: v.Transport}
		if !allowed[k] {
			continue
		}
		t.Links = append(t.Links, v)
		a := am.LinkTotals[k]
		a.RXBytes += v.RX
		a.TXBytes += v.TX
		a.Dropped += v.Dropped
		a.MTUErrors += v.MTUErrors
		if v.TCP {
			if a.TCP {
				a.TCPCounters.Add(v.TCPCounters)
			} else {
				a.TCP, a.TCPCounters = true, v.TCPCounters
			}
		}
		am.LinkTotals[k] = a
	}
	t.Events = maps.Clone(t.Events)
	am.Events = t.Events
	st.Telemetry = &t
	am.Counters = make(map[string]uint64)
	for k := range meteredAgentCounters {
		if v, ok := st.Counters[k]; ok {
			am.Counters[k] = v
		}
	}
	for k, v := range st.Counters {
		if _, _, loop := model.ParseLoopCounter(k); loop {
			am.Counters[k] = v
		}
	}
	if st.LinkState != nil {
		am.LinkStateCounters = make(map[string]uint64)
		for k := range meteredLinkStateCounters {
			if v, ok := st.LinkState.Counters[k]; ok {
				am.LinkStateCounters[k] = v
			}
		}
	}
}

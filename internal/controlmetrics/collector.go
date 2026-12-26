// Package controlmetrics exposes GraphNet controller state and agent telemetry
// as Prometheus metrics on a dedicated registry and HTTP handler.
package controlmetrics

import (
	"net/http"
	"strings"
	"time"

	"github.com/eddiexyang/graphnet/internal/control"
	"github.com/eddiexyang/graphnet/internal/model"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

// Source provides a read-only metrics snapshot from a controller Server.
type Source interface {
	Metrics() (control.MetricsSnapshot, error)
}

// Collector exports GraphNet controller telemetry using constant Prometheus
// metrics assembled per scrape.
type Collector struct {
	source Source

	buildInfo        *prometheus.Desc
	sourceUp         *prometheus.Desc
	controllerLeader *prometheus.Desc
	reportErrors     *prometheus.Desc

	agentInfo            *prometheus.Desc
	agentConnected       *prometheus.Desc
	agentLastSeen        *prometheus.Desc
	agentLastReport      *prometheus.Desc
	agentAppliedRevision *prometheus.Desc
	agentConfigError     *prometheus.Desc
	agentRuntimeError    *prometheus.Desc
	agentCPUPercent      *prometheus.Desc
	agentGoMemoryBytes   *prometheus.Desc
	agentHeapBytes       *prometheus.Desc
	agentGoroutines      *prometheus.Desc
	agentUptimeSeconds   *prometheus.Desc
	agentSessionRetained *prometheus.Desc

	edgeInfo                  *prometheus.Desc
	edgeUp                    *prometheus.Desc
	links                     *prometheus.Desc
	edgeActiveTransport       *prometheus.Desc
	edgeActiveRTTSeconds      *prometheus.Desc
	edgeActiveLossRatio       *prometheus.Desc
	edgeActiveSince           *prometheus.Desc
	edgeActiveStreamSessions  *prometheus.Desc
	edgeActiveFlaps           *prometheus.Desc
	linkRXBytesTotal          *prometheus.Desc
	linkTXBytesTotal          *prometheus.Desc
	linkDroppedPacketsTotal   *prometheus.Desc
	linkMTUErrorsTotal        *prometheus.Desc
	linkTCPCwnd               *prometheus.Desc
	agentEventsTotal          *prometheus.Desc
	agentSessionHopFailures   *prometheus.Desc
	agentSessionRebuilds      *prometheus.Desc
	agentSessionReplayReqs    *prometheus.Desc
	agentSessionGone          *prometheus.Desc
	agentSessionRouteResets   *prometheus.Desc
	agentSessionExitResets    *prometheus.Desc
	agentMuxResentFrames      *prometheus.Desc
	agentRelayForwardedBytes  *prometheus.Desc
	agentRelayCopiedBytes     *prometheus.Desc
	agentMTUDroppedPackets    *prometheus.Desc
	agentTCPAccessRefused     *prometheus.Desc
	agentPeerPacketsDropped   *prometheus.Desc
	agentHandshakeFailures    *prometheus.Desc
	agentLoopDroppedPackets   *prometheus.Desc
	agentLinkStateSPFRan      *prometheus.Desc
	agentLinkStateApplyErrors *prometheus.Desc
}

// NewCollector returns a Prometheus Collector backed by source.
func NewCollector(source Source) *Collector {
	return &Collector{
		source: source,

		buildInfo:        prometheus.NewDesc("graphnet_build_info", "GraphNet controller build information.", []string{"version"}, nil),
		sourceUp:         prometheus.NewDesc("graphnet_metrics_source_up", "Whether reading the controller state for metrics succeeded (1=up, 0=error).", nil, nil),
		controllerLeader: prometheus.NewDesc("graphnet_controller_leader", "Whether this controller is the Raft cluster leader (1=leader, 0=follower).", nil, nil),
		reportErrors:     prometheus.NewDesc("graphnet_agent_report_errors_total", "Total agent telemetry reports rejected by validation.", nil, nil),

		agentInfo:            prometheus.NewDesc("graphnet_agent_info", "Configured agent metadata.", []string{"agent_id", "name", "version"}, nil),
		agentConnected:       prometheus.NewDesc("graphnet_agent_connected", "Whether the agent is currently connected and fresh (1=connected, 0=offline).", []string{"agent_id"}, nil),
		agentLastSeen:        prometheus.NewDesc("graphnet_agent_last_seen_timestamp_seconds", "Unix timestamp when the agent was last seen.", []string{"agent_id"}, nil),
		agentLastReport:      prometheus.NewDesc("graphnet_agent_last_report_timestamp_seconds", "Unix timestamp of the agent's last full report.", []string{"agent_id"}, nil),
		agentAppliedRevision: prometheus.NewDesc("graphnet_agent_applied_revision", "Configuration revision applied by the online agent.", []string{"agent_id"}, nil),
		agentConfigError:     prometheus.NewDesc("graphnet_agent_config_error", "Whether the online agent reported a configuration error (1=error, 0=ok).", []string{"agent_id"}, nil),
		agentRuntimeError:    prometheus.NewDesc("graphnet_agent_runtime_error", "Whether the online agent reported a runtime error (1=error, 0=ok).", []string{"agent_id"}, nil),
		agentCPUPercent:      prometheus.NewDesc("graphnet_agent_cpu_percent", "Agent process CPU utilization percentage.", []string{"agent_id"}, nil),
		agentGoMemoryBytes:   prometheus.NewDesc("graphnet_agent_go_memory_bytes", "Agent Go runtime memory usage in bytes.", []string{"agent_id"}, nil),
		agentHeapBytes:       prometheus.NewDesc("graphnet_agent_heap_bytes", "Agent Go heap allocated bytes.", []string{"agent_id"}, nil),
		agentGoroutines:      prometheus.NewDesc("graphnet_agent_goroutines", "Agent live goroutine count.", []string{"agent_id"}, nil),
		agentUptimeSeconds:   prometheus.NewDesc("graphnet_agent_uptime_seconds", "Agent process uptime in seconds.", []string{"agent_id"}, nil),
		agentSessionRetained: prometheus.NewDesc("graphnet_agent_session_retained_bytes", "Bytes currently retained in stream proxy replay buffers on the agent.", []string{"agent_id"}, nil),

		edgeInfo:                 prometheus.NewDesc("graphnet_edge_info", "Enabled configured edge metadata.", []string{"network_id", "network_name", "edge_id", "agent_a", "agent_b"}, nil),
		edgeUp:                   prometheus.NewDesc("graphnet_edge_up", "Whether an edge has at least one healthy link from this agent (1=up, 0=down).", []string{"agent_id", "network_id", "edge_id"}, nil),
		links:                    prometheus.NewDesc("graphnet_links", "Current link count by network, edge, transport, and state for online agents.", []string{"agent_id", "network_id", "edge_id", "transport", "state"}, nil),
		edgeActiveTransport:      prometheus.NewDesc("graphnet_edge_active_transport", "Transport currently active on an edge for an online agent.", []string{"agent_id", "network_id", "edge_id", "transport"}, nil),
		edgeActiveRTTSeconds:     prometheus.NewDesc("graphnet_edge_active_rtt_seconds", "Measured RTT in seconds on the dialing end of an active link.", []string{"agent_id", "network_id", "edge_id"}, nil),
		edgeActiveLossRatio:      prometheus.NewDesc("graphnet_edge_active_loss_ratio", "Measured packet loss ratio on the active link.", []string{"agent_id", "network_id", "edge_id"}, nil),
		edgeActiveSince:          prometheus.NewDesc("graphnet_edge_active_since_timestamp_seconds", "Unix timestamp when the active link entered its current state.", []string{"agent_id", "network_id", "edge_id"}, nil),
		edgeActiveStreamSessions: prometheus.NewDesc("graphnet_edge_active_stream_sessions", "Active stream proxy sessions carried on the active link.", []string{"agent_id", "network_id", "edge_id"}, nil),
		edgeActiveFlaps:          prometheus.NewDesc("graphnet_edge_active_flaps", "Link flap count within the flap window on the active link.", []string{"agent_id", "network_id", "edge_id"}, nil),

		linkRXBytesTotal:        prometheus.NewDesc("graphnet_link_rx_bytes_total", "Monotonic received bytes across link lifetimes.", []string{"agent_id", "network_id", "edge_id", "transport"}, nil),
		linkTXBytesTotal:        prometheus.NewDesc("graphnet_link_tx_bytes_total", "Monotonic transmitted bytes across link lifetimes.", []string{"agent_id", "network_id", "edge_id", "transport"}, nil),
		linkDroppedPacketsTotal: prometheus.NewDesc("graphnet_link_dropped_packets_total", "Monotonic dropped packets on full link send queues.", []string{"agent_id", "network_id", "edge_id", "transport"}, nil),
		linkMTUErrorsTotal:      prometheus.NewDesc("graphnet_link_mtu_errors_total", "Monotonic MTU (EMSGSIZE) errors on links.", []string{"agent_id", "network_id", "edge_id", "transport"}, nil),
		// Loss on a Link carried by TCP never reaches its probes: the kernel
		// retransmits what was lost. tcpCounters count it.
		linkTCPCwnd:      prometheus.NewDesc("graphnet_link_tcp_cwnd_segments", "Congestion window in segments of the TCP connection under the active link (tcpi_snd_cwnd).", []string{"agent_id", "network_id", "edge_id", "transport"}, nil),
		agentEventsTotal: prometheus.NewDesc("graphnet_agent_events_total", "Monotonic count of agent events by kind.", []string{"agent_id", "kind"}, nil),

		agentSessionHopFailures:   prometheus.NewDesc("graphnet_agent_session_hop_failures_total", "Monotonic stream proxy hop failures.", []string{"agent_id"}, nil),
		agentSessionRebuilds:      prometheus.NewDesc("graphnet_agent_session_rebuilds_total", "Monotonic stream proxy chain rebuilds.", []string{"agent_id"}, nil),
		agentSessionReplayReqs:    prometheus.NewDesc("graphnet_agent_session_replay_requests_total", "Monotonic stream proxy replay requests sent.", []string{"agent_id"}, nil),
		agentSessionGone:          prometheus.NewDesc("graphnet_agent_session_gone_total", "Monotonic egress session ends finished because their ingress answered that it had ended the session.", []string{"agent_id"}, nil),
		agentSessionRouteResets:   prometheus.NewDesc("graphnet_agent_session_route_resets_total", "Monotonic stream proxy session route resets.", []string{"agent_id"}, nil),
		agentSessionExitResets:    prometheus.NewDesc("graphnet_agent_session_exit_resets_total", "Monotonic stream proxy session exit resets.", []string{"agent_id"}, nil),
		agentMuxResentFrames:      prometheus.NewDesc("graphnet_agent_mux_resent_frames_total", "Monotonic mux frames resent across link changes.", []string{"agent_id"}, nil),
		agentRelayForwardedBytes:  prometheus.NewDesc("graphnet_agent_relay_forwarded_bytes_total", "Monotonic bytes forwarded by stream relay hops.", []string{"agent_id"}, nil),
		agentRelayCopiedBytes:     prometheus.NewDesc("graphnet_agent_relay_copied_bytes_total", "Monotonic bytes copied by stream relay hops.", []string{"agent_id"}, nil),
		agentMTUDroppedPackets:    prometheus.NewDesc("graphnet_agent_mtu_dropped_packets_total", "Monotonic packets dropped exceeding network MTU.", []string{"agent_id"}, nil),
		agentTCPAccessRefused:     prometheus.NewDesc("graphnet_agent_tcp_access_refused_total", "Monotonic TCP proxy connections refused by scope.", []string{"agent_id", "scope"}, nil),
		agentPeerPacketsDropped:   prometheus.NewDesc("graphnet_agent_peer_packets_dropped_total", "Monotonic packets from peers dropped by reason.", []string{"agent_id", "reason"}, nil),
		agentLoopDroppedPackets:   prometheus.NewDesc("graphnet_agent_loop_dropped_packets_total", "Monotonic packets an agent read from a GraphNet interface and dropped because they would loop, by network and reason: tun_packet_routed_back_to_own_exit (the agent is the exit of their destination, so the host routing them into the interface would bring them back to it) or agent_traffic_routed_into_tun (the agent's own traffic to a link peer, a controller or a STUN server, routed into the interface).", []string{"agent_id", "network_id", "reason"}, nil),
		agentHandshakeFailures:    prometheus.NewDesc("graphnet_agent_handshake_failures_total", "Monotonic link handshake failures by reason.", []string{"agent_id", "reason"}, nil),
		agentLinkStateSPFRan:      prometheus.NewDesc("graphnet_agent_linkstate_spf_runs_total", "Monotonic link-state SPF recalculations.", []string{"agent_id"}, nil),
		agentLinkStateApplyErrors: prometheus.NewDesc("graphnet_agent_linkstate_route_apply_errors_total", "Monotonic link-state route apply errors.", []string{"agent_id"}, nil),
	}
}

// Describe sends all metric descriptors to ch.
func (c *Collector) Describe(ch chan<- *prometheus.Desc) {
	ch <- processCPU
	ch <- linkDown
	ch <- probeRTT
	for _, d := range probeMetrics {
		ch <- d
	}
	ch <- c.buildInfo
	ch <- c.sourceUp
	ch <- c.controllerLeader
	ch <- c.reportErrors

	ch <- c.agentInfo
	ch <- c.agentConnected
	ch <- c.agentLastSeen
	ch <- c.agentLastReport
	ch <- c.agentAppliedRevision
	ch <- c.agentConfigError
	ch <- c.agentRuntimeError
	ch <- c.agentCPUPercent
	ch <- c.agentGoMemoryBytes
	ch <- c.agentHeapBytes
	ch <- c.agentGoroutines
	ch <- c.agentUptimeSeconds
	ch <- c.agentSessionRetained

	ch <- c.edgeInfo
	ch <- c.edgeUp
	ch <- c.links
	ch <- c.edgeActiveTransport
	ch <- c.edgeActiveRTTSeconds
	ch <- c.edgeActiveLossRatio
	ch <- c.edgeActiveSince
	ch <- c.edgeActiveStreamSessions
	ch <- c.edgeActiveFlaps

	ch <- c.linkRXBytesTotal
	ch <- c.linkTXBytesTotal
	ch <- c.linkDroppedPacketsTotal
	ch <- c.linkMTUErrorsTotal
	ch <- c.linkTCPCwnd
	for _, d := range tcpCounters {
		ch <- d.desc
	}
	ch <- c.agentEventsTotal

	ch <- c.agentSessionHopFailures
	ch <- c.agentSessionRebuilds
	ch <- c.agentSessionReplayReqs
	ch <- c.agentSessionGone
	ch <- c.agentSessionRouteResets
	ch <- c.agentSessionExitResets
	ch <- c.agentMuxResentFrames
	ch <- c.agentRelayForwardedBytes
	ch <- c.agentRelayCopiedBytes
	ch <- c.agentMTUDroppedPackets
	ch <- c.agentTCPAccessRefused
	ch <- c.agentPeerPacketsDropped
	ch <- c.agentHandshakeFailures
	ch <- c.agentLoopDroppedPackets
	ch <- c.agentLinkStateSPFRan
	ch <- c.agentLinkStateApplyErrors
}

// Collect reads the current MetricsSnapshot and emits constant metrics.
func (c *Collector) Collect(ch chan<- prometheus.Metric) {
	snap, err := c.source.Metrics()
	ch <- prometheus.MustNewConstMetric(c.buildInfo, prometheus.GaugeValue, 1, snap.Version)
	if err != nil {
		ch <- prometheus.MustNewConstMetric(c.sourceUp, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.sourceUp, prometheus.GaugeValue, 1)
	if snap.HasCluster {
		ch <- prometheus.MustNewConstMetric(c.controllerLeader, prometheus.GaugeValue, boolFloat(snap.IsLeader))
	}
	ch <- prometheus.MustNewConstMetric(c.reportErrors, prometheus.CounterValue, float64(snap.ReportErrors))

	// Track which (agent, network, edge) tuples have at least one healthy link.
	type edgeEndKey struct {
		agentID   model.ID
		networkID model.ID
		edgeID    model.ID
	}
	healthyEdgeEnd := map[edgeEndKey]bool{}

	for _, am := range snap.Agents {
		aid := string(am.ID)
		st := am.Status
		ch <- prometheus.MustNewConstMetric(c.agentInfo, prometheus.GaugeValue, 1, aid, am.Name, st.Version)
		ch <- prometheus.MustNewConstMetric(c.agentConnected, prometheus.GaugeValue, boolFloat(st.Connected), aid)
		if !st.LastSeen.IsZero() {
			ch <- prometheus.MustNewConstMetric(c.agentLastSeen, prometheus.GaugeValue, unixSeconds(st.LastSeen), aid)
		}
		if st.Connected {
			if !st.ReportedAt.IsZero() {
				ch <- prometheus.MustNewConstMetric(c.agentLastReport, prometheus.GaugeValue, unixSeconds(st.ReportedAt), aid)
			}
			ch <- prometheus.MustNewConstMetric(c.agentAppliedRevision, prometheus.GaugeValue, float64(st.AppliedRevision), aid)
			ch <- prometheus.MustNewConstMetric(c.agentConfigError, prometheus.GaugeValue, boolFloat(st.ConfigError != ""), aid)
			ch <- prometheus.MustNewConstMetric(c.agentRuntimeError, prometheus.GaugeValue, boolFloat(st.RuntimeError != ""), aid)
			ch <- prometheus.MustNewConstMetric(c.agentSessionRetained, prometheus.GaugeValue, float64(st.Counters["session_retained_bytes"]), aid)
			if res := st.Resources; res != nil {
				if res.ProcessCPUSeconds != nil {
					ch <- prometheus.MustNewConstMetric(processCPU, prometheus.CounterValue, *res.ProcessCPUSeconds, aid)
				}
				if res.CPUPercent != nil {
					ch <- prometheus.MustNewConstMetric(c.agentCPUPercent, prometheus.GaugeValue, *res.CPUPercent, aid)
				}
				ch <- prometheus.MustNewConstMetric(c.agentGoMemoryBytes, prometheus.GaugeValue, float64(res.GoMemoryBytes), aid)
				ch <- prometheus.MustNewConstMetric(c.agentHeapBytes, prometheus.GaugeValue, float64(res.HeapBytes), aid)
				ch <- prometheus.MustNewConstMetric(c.agentGoroutines, prometheus.GaugeValue, float64(res.Goroutines), aid)
				ch <- prometheus.MustNewConstMetric(c.agentUptimeSeconds, prometheus.GaugeValue, float64(res.UptimeSeconds), aid)
			}

			// Aggregate LinkStatus counts by (network, edge, transport, state) so
			// multiple links in the same state never emit duplicate label sets.
			type linkGroupKey struct {
				networkID model.ID
				edgeID    model.ID
				transport model.Transport
				state     string
			}
			linkCounts := map[linkGroupKey]float64{}
			activeSeen := map[edgeEndKey]bool{}
			for _, l := range st.Links {
				if tcp := l.TCP; tcp != nil && l.Active && tcp.Fields&model.TCPSndCwnd != 0 {
					ch <- prometheus.MustNewConstMetric(c.linkTCPCwnd, prometheus.GaugeValue, float64(tcp.SndCwnd), aid, string(l.NetworkID), string(l.EdgeID), string(l.Transport))
				}
				endKey := edgeEndKey{agentID: am.ID, networkID: l.NetworkID, edgeID: l.EdgeID}
				if l.Healthy {
					healthyEdgeEnd[endKey] = true
				}
				linkCounts[linkGroupKey{
					networkID: l.NetworkID,
					edgeID:    l.EdgeID,
					transport: l.Transport,
					state:     normalizeLinkState(l.State),
				}]++

				if l.Active && !activeSeen[endKey] {
					activeSeen[endKey] = true
					nid, eid := string(l.NetworkID), string(l.EdgeID)
					ch <- prometheus.MustNewConstMetric(c.edgeActiveTransport, prometheus.GaugeValue, 1, aid, nid, eid, string(l.Transport))
					if !l.Accepted && l.RTTMillis > 0 {
						ch <- prometheus.MustNewConstMetric(c.edgeActiveRTTSeconds, prometheus.GaugeValue, l.RTTMillis/1000.0, aid, nid, eid)
					}
					ch <- prometheus.MustNewConstMetric(c.edgeActiveLossRatio, prometheus.GaugeValue, l.Loss, aid, nid, eid)
					if !l.Since.IsZero() {
						ch <- prometheus.MustNewConstMetric(c.edgeActiveSince, prometheus.GaugeValue, unixSeconds(l.Since), aid, nid, eid)
					}
					ch <- prometheus.MustNewConstMetric(c.edgeActiveStreamSessions, prometheus.GaugeValue, float64(l.StreamSessions), aid, nid, eid)
					ch <- prometheus.MustNewConstMetric(c.edgeActiveFlaps, prometheus.GaugeValue, float64(l.Flaps), aid, nid, eid)
				}
			}

			for gk, count := range linkCounts {
				ch <- prometheus.MustNewConstMetric(c.links, prometheus.GaugeValue, count, aid, string(gk.networkID), string(gk.edgeID), string(gk.transport), gk.state)
			}
		}

		if st.Telemetry != nil {
			collectProbes(ch, aid, st.Telemetry)
		}
		// Monotonic link counters.
		for lk, totals := range am.LinkTotals {
			nid, eid, tr := string(lk.NetworkID), string(lk.EdgeID), string(lk.Transport)
			ch <- prometheus.MustNewConstMetric(c.linkRXBytesTotal, prometheus.CounterValue, float64(totals.RXBytes), aid, nid, eid, tr)
			ch <- prometheus.MustNewConstMetric(c.linkTXBytesTotal, prometheus.CounterValue, float64(totals.TXBytes), aid, nid, eid, tr)
			ch <- prometheus.MustNewConstMetric(c.linkDroppedPacketsTotal, prometheus.CounterValue, float64(totals.Dropped), aid, nid, eid, tr)
			ch <- prometheus.MustNewConstMetric(c.linkMTUErrorsTotal, prometheus.CounterValue, float64(totals.MTUErrors), aid, nid, eid, tr)
			if totals.TCP {
				for _, d := range tcpCounters {
					if totals.TCPCounters.Fields&d.field != 0 {
						ch <- prometheus.MustNewConstMetric(d.desc, prometheus.CounterValue, d.value(totals.TCPCounters), aid, nid, eid, tr)
					}
				}
			}
		}

		// Monotonic agent event counters.
		for kind, count := range am.Events {
			ch <- prometheus.MustNewConstMetric(c.agentEventsTotal, prometheus.CounterValue, float64(count), aid, kind)
		}

		// Monotonic agent data-plane counters.
		c.collectAgentCounters(ch, aid, am.Counters)

		// Monotonic link-state counters.
		if v, ok := am.LinkStateCounters["spf_runs"]; ok {
			ch <- prometheus.MustNewConstMetric(c.agentLinkStateSPFRan, prometheus.CounterValue, float64(v), aid)
		}
		if v, ok := am.LinkStateCounters["route_apply_errors"]; ok {
			ch <- prometheus.MustNewConstMetric(c.agentLinkStateApplyErrors, prometheus.CounterValue, float64(v), aid)
		}
	}

	// Configured enabled edges: emit edge_info once per edge and edge_up for both ends.
	type edgeKey struct {
		networkID model.ID
		edgeID    model.ID
	}
	seenEdges := map[edgeKey]bool{}
	seenEnds := map[edgeEndKey]bool{}
	for _, e := range snap.Edges {
		ek := edgeKey{networkID: e.NetworkID, edgeID: e.EdgeID}
		if !seenEdges[ek] {
			seenEdges[ek] = true
			ch <- prometheus.MustNewConstMetric(c.edgeInfo, prometheus.GaugeValue, 1, string(e.NetworkID), e.NetworkName, string(e.EdgeID), string(e.AgentA), string(e.AgentB))
		}
		for _, aid := range []model.ID{e.AgentA, e.AgentB} {
			if aid == "" {
				continue
			}
			endKey := edgeEndKey{agentID: aid, networkID: e.NetworkID, edgeID: e.EdgeID}
			if seenEnds[endKey] {
				continue
			}
			seenEnds[endKey] = true
			ch <- prometheus.MustNewConstMetric(c.edgeUp, prometheus.GaugeValue, boolFloat(healthyEdgeEnd[endKey]), string(aid), string(e.NetworkID), string(e.EdgeID))
		}
	}
}

func (c *Collector) collectAgentCounters(ch chan<- prometheus.Metric, aid string, counters map[string]uint64) {
	for k, v := range counters {
		val := float64(v)
		switch k {
		case "session_hop_failures":
			ch <- prometheus.MustNewConstMetric(c.agentSessionHopFailures, prometheus.CounterValue, val, aid)
		case "session_rebuilds":
			ch <- prometheus.MustNewConstMetric(c.agentSessionRebuilds, prometheus.CounterValue, val, aid)
		case "session_replay_requests":
			ch <- prometheus.MustNewConstMetric(c.agentSessionReplayReqs, prometheus.CounterValue, val, aid)
		case "session_gone":
			ch <- prometheus.MustNewConstMetric(c.agentSessionGone, prometheus.CounterValue, val, aid)
		case "session_route_resets":
			ch <- prometheus.MustNewConstMetric(c.agentSessionRouteResets, prometheus.CounterValue, val, aid)
		case "session_exit_resets":
			ch <- prometheus.MustNewConstMetric(c.agentSessionExitResets, prometheus.CounterValue, val, aid)
		case "mux_resent_frames":
			ch <- prometheus.MustNewConstMetric(c.agentMuxResentFrames, prometheus.CounterValue, val, aid)
		case "relay_forwarded_bytes":
			ch <- prometheus.MustNewConstMetric(c.agentRelayForwardedBytes, prometheus.CounterValue, val, aid)
		case "relay_copied_bytes":
			ch <- prometheus.MustNewConstMetric(c.agentRelayCopiedBytes, prometheus.CounterValue, val, aid)
		case "mtu_dropped":
			ch <- prometheus.MustNewConstMetric(c.agentMTUDroppedPackets, prometheus.CounterValue, val, aid)
		case "tcp_access_refused_remote":
			ch <- prometheus.MustNewConstMetric(c.agentTCPAccessRefused, prometheus.CounterValue, val, aid, "remote")
		case "tcp_access_refused_local":
			ch <- prometheus.MustNewConstMetric(c.agentTCPAccessRefused, prometheus.CounterValue, val, aid, "local")
		default:
			if network, reason, ok := model.ParseLoopCounter(k); ok {
				ch <- prometheus.MustNewConstMetric(c.agentLoopDroppedPackets, prometheus.CounterValue, val, aid, string(network), reason)
			} else if reason, ok := strings.CutPrefix(k, "peer_packets_dropped_"); ok {
				ch <- prometheus.MustNewConstMetric(c.agentPeerPacketsDropped, prometheus.CounterValue, val, aid, reason)
			} else if reason, ok := strings.CutPrefix(k, "handshake_failed_"); ok {
				ch <- prometheus.MustNewConstMetric(c.agentHandshakeFailures, prometheus.CounterValue, val, aid, reason)
			}
		}
	}
}

func normalizeLinkState(state model.LinkState) string {
	switch state {
	case model.LinkDialing,
		model.LinkHandshaking,
		model.LinkProbing,
		model.LinkHealthy,
		model.LinkSelected,
		model.LinkHeld,
		model.LinkDraining,
		model.LinkRetiring,
		model.LinkFailed:
		return string(state)
	case "":
		return "unknown"
	default:
		return "other"
	}
}

func boolFloat(b bool) float64 {
	if b {
		return 1
	}
	return 0
}

func unixSeconds(t time.Time) float64 {
	return float64(t.UnixNano()) / 1e9
}

// Handler returns an HTTP handler serving /metrics from an isolated registry
// containing Go runtime, process, and GraphNet controller collectors.
func Handler(source Source) http.Handler {
	reg := prometheus.NewRegistry()
	reg.MustRegister(
		collectors.NewGoCollector(),
		collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		NewCollector(source),
	)
	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(reg, promhttp.HandlerOpts{
		Timeout:             10 * time.Second,
		MaxRequestsInFlight: 2,
		ErrorHandling:       promhttp.ContinueOnError,
	}))
	return mux
}

var processCPU = prometheus.NewDesc("graphnet_agent_process_cpu_seconds_total", "Process CPU time in seconds across all cores.", []string{"agent_id"}, nil)
var linkDown = prometheus.NewDesc("graphnet_agent_link_down_total", "Previously up links closed by reason. Closed includes unclassified exits.", []string{"agent_id", "reason"}, nil)

// tcpCounters are the kernel's counts (TCP_INFO) of the TCP connections
// under links, summed across link lifetimes, each exported only where the
// Agent's kernel fills its field. Links that share one TCP connection each
// count all of it.
var tcpCounters = [...]struct {
	field model.TCPField
	desc  *prometheus.Desc
	value func(model.TCPCounters) float64
}{
	{model.TCPRetransSegs, tcpDesc("retransmitted_segments_total", "TCP segments retransmitted (tcpi_total_retrans)."), func(c model.TCPCounters) float64 { return float64(c.RetransSegs) }},
	{model.TCPRetransBytes, tcpDesc("retransmitted_bytes_total", "TCP bytes retransmitted (tcpi_bytes_retrans)."), func(c model.TCPCounters) float64 { return float64(c.RetransBytes) }},
	{model.TCPDSACKDups, tcpDesc("dsack_duplicate_segments_total", "Retransmitted TCP segments the peer reported it already had, retransmissions of segments that were not lost (tcpi_dsack_dups)."), func(c model.TCPCounters) float64 { return float64(c.DSACKDups) }},
	{model.TCPRTOs, tcpDesc("rto_total", "TCP retransmission timeouts (tcpi_total_rto)."), func(c model.TCPCounters) float64 { return float64(c.RTOs) }},
	{model.TCPRTORecoveries, tcpDesc("rto_recoveries_total", "TCP loss recoveries started by a retransmission timeout (tcpi_total_rto_recoveries)."), func(c model.TCPCounters) float64 { return float64(c.RTORecoveries) }},
	{model.TCPRTOTime, tcpDesc("rto_recovery_seconds_total", "Time TCP spent in recoveries started by a retransmission timeout (tcpi_total_rto_time)."), func(c model.TCPCounters) float64 { return float64(c.RTOTimeMs) / 1000 }},
	{model.TCPDataSegsOut, tcpDesc("data_segments_sent_total", "TCP data segments sent, retransmissions included (tcpi_data_segs_out)."), func(c model.TCPCounters) float64 { return float64(c.DataSegsOut) }},
	{model.TCPBytesSent, tcpDesc("sent_bytes_total", "TCP data bytes sent, retransmissions included (tcpi_bytes_sent)."), func(c model.TCPCounters) float64 { return float64(c.BytesSent) }},
}

func tcpDesc(name, help string) *prometheus.Desc {
	return prometheus.NewDesc("graphnet_link_tcp_"+name, help+" Monotonic across link lifetimes.", []string{"agent_id", "network_id", "edge_id", "transport"}, nil)
}

func probeDesc(name, help string) *prometheus.Desc {
	return prometheus.NewDesc("graphnet_link_"+name, help, []string{"agent_id", "network_id", "edge_id", "transport", "role", "selected"}, nil)
}

var probeRTT = probeDesc("probe_rtt_seconds", "Round trip time of successful probes by selection at enqueue.")
var probeMetrics = [...]*prometheus.Desc{
	probeDesc("probes_sent_total", "Heartbeat probes queued for transmission."),
	probeDesc("probes_success_total", "Queued probes answered in time."),
	probeDesc("probes_timeout_total", "Queued probes expired without a response."),
	probeDesc("probes_cancelled_total", "Probes pending when the link closed."),
	probeDesc("probes_rejected_total", "Probe enqueue attempts rejected by a full queue."),
	probeDesc("probes_pending", "Outstanding probes."),
}

func collectProbes(ch chan<- prometheus.Metric, aid string, t *model.ProcessTelemetry) {
	for i, k := range model.DownReasons {
		ch <- prometheus.MustNewConstMetric(linkDown, prometheus.CounterValue, float64(t.Down[i]), aid, k)
	}
	for _, v := range t.Links {
		role := "dialer"
		if v.Accepted {
			role = "acceptor"
		}
		for i, p := range v.Probes {
			labels := []string{aid, string(v.NetworkID), string(v.EdgeID), string(v.Transport), role, []string{"false", "true"}[i]}
			for j, value := range [...]uint64{p.Sent, p.Success, p.Timeout, p.Cancelled, p.Rejected, p.Pending} {
				typ := prometheus.CounterValue
				if j == len(probeMetrics)-1 {
					typ = prometheus.GaugeValue
				}
				ch <- prometheus.MustNewConstMetric(probeMetrics[j], typ, float64(value), labels...)
			}
			buckets := make(map[float64]uint64, len(model.RTTBounds))
			for j, b := range model.RTTBounds {
				buckets[b] = p.Buckets[j]
			}
			ch <- prometheus.MustNewConstHistogram(probeRTT, p.Success, p.SumSeconds, buckets, labels...)
		}
	}
}

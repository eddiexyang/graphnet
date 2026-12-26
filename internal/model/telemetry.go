package model

import (
	"strings"
	"time"
)

type LinkStatus struct {
	RecentSuccess uint64    `json:"recent_success"`
	RecentTimeout uint64    `json:"recent_timeout"`
	ProbeWindow   bool      `json:"probe_window,omitempty"`
	NetworkID     ID        `json:"network_id"`
	EdgeID        ID        `json:"edge_id"`
	LinkID        string    `json:"link_id"`
	CandidateID   string    `json:"candidate_id"`
	Transport     Transport `json:"transport"`
	Local         string    `json:"local,omitempty"`
	ObservedLocal string    `json:"observed_local,omitempty"`
	Remote        string    `json:"remote"`
	Healthy       bool      `json:"healthy"`
	// Unhealthy marks a Link that failed but stays open as its Edge's only
	// path. It carries traffic only while nothing healthy is available.
	Unhealthy bool    `json:"unhealthy,omitempty"`
	Active    bool    `json:"active"`
	RTTMillis float64 `json:"rtt_ms"`
	Loss      float64 `json:"loss"`
	RXBytes   uint64  `json:"rx_bytes"`
	TXBytes   uint64  `json:"tx_bytes"`
	// Dropped counts packets a full send queue discarded. StreamSessions
	// counts the Edge's streams, on its active Link.
	Dropped        uint64 `json:"dropped,omitempty"`
	StreamSessions uint32 `json:"stream_sessions,omitempty"`
	// State is where the Link stands in its Edge, since Since. Reason says
	// why a Link is not selected, is held or failed.
	State  LinkState  `json:"state,omitempty"`
	Reason LinkReason `json:"reason,omitzero"`
	Since  time.Time  `json:"since,omitzero"`
	// Flaps counts the Link's candidate going up or down within FlapWindow.
	Flaps     uint32    `json:"flaps,omitempty"`
	MTUErrors MTUErrors `json:"mtu_errors,omitzero"`
	// Received is when anything, a heartbeat or traffic, last arrived on
	// the Link.
	Received time.Time `json:"received,omitzero"`
	// Accepted marks the end that accepted the Link. It samples RTT rarely;
	// the dialing end's RTT is current.
	Accepted bool `json:"accepted,omitempty"`
	// TCP is the kernel's view of the TCP connection the Link runs on; absent
	// for other Links and from Agents up to v0.2.13.
	TCP *TCPInfo `json:"tcp,omitempty"`
}

// TCPInfo is what the kernel reports of a Link's TCP connection (TCP_INFO):
// its counts so far and its congestion window now.
type TCPInfo struct {
	TCPCounters
	// SndCwnd is the congestion window in segments (tcpi_snd_cwnd).
	SndCwnd uint32 `json:"snd_cwnd"`
}

// TCPField is one of TCP_INFO's fields. A kernel fills those its struct
// tcp_info has: an older one returns fewer, and Fields leaves out the rest.
type TCPField uint16

const (
	TCPSndCwnd TCPField = 1 << iota
	TCPRetransSegs
	TCPRetransBytes
	TCPDSACKDups
	TCPRTOs
	TCPRTORecoveries
	TCPRTOTime
	TCPDataSegsOut
	TCPBytesSent
)

// TCPCounters count over TCP connections' lives what TCP_INFO reports. Loss
// on a TCP-carried Link shows here, not in its probes: the kernel
// retransmits what was lost.
type TCPCounters struct {
	// Fields are those the kernel filled; the others are 0 and not counts.
	Fields TCPField `json:"fields"`
	// RetransSegs and RetransBytes are the segments and bytes retransmitted
	// (tcpi_total_retrans, tcpi_bytes_retrans).
	RetransSegs  uint64 `json:"retrans_segs"`
	RetransBytes uint64 `json:"retrans_bytes"`
	// DSACKDups is the retransmitted segments the peer reported it already
	// had (tcpi_dsack_dups): retransmissions of segments that were not lost.
	DSACKDups uint64 `json:"dsack_dups"`
	// RTOs, RTORecoveries and RTOTimeMs are the retransmission timeouts, the
	// recoveries they started and the milliseconds spent in those
	// (tcpi_total_rto, tcpi_total_rto_recoveries, tcpi_total_rto_time; from
	// Linux 6.7).
	RTOs          uint64 `json:"rtos"`
	RTORecoveries uint64 `json:"rto_recoveries"`
	RTOTimeMs     uint64 `json:"rto_time_ms"`
	// DataSegsOut and BytesSent are the data segments and bytes sent,
	// retransmissions included (tcpi_data_segs_out, tcpi_bytes_sent).
	DataSegsOut uint64 `json:"data_segs_out"`
	BytesSent   uint64 `json:"bytes_sent"`
}

// Add counts v's too. A sum has a field only if both had it.
func (c *TCPCounters) Add(v TCPCounters) {
	c.Fields &= v.Fields
	c.RetransSegs += v.RetransSegs
	c.RetransBytes += v.RetransBytes
	c.DSACKDups += v.DSACKDups
	c.RTOs += v.RTOs
	c.RTORecoveries += v.RTORecoveries
	c.RTOTimeMs += v.RTOTimeMs
	c.DataSegsOut += v.DataSegsOut
	c.BytesSent += v.BytesSent
}

// AttemptLinkID is the LinkID of a candidate being dialed, which has no
// Link yet; Link IDs are hexadecimal, so the two never collide.
func AttemptLinkID(candidate string) string { return "attempt:" + candidate }

// FlapWindow is the window LinkStatus.Flaps counts in.
const FlapWindow = 10 * time.Minute

type LinkState string

const (
	LinkDialing     LinkState = "dialing"
	LinkHandshaking LinkState = "handshaking"
	// LinkProbing has not yet had its full-size probe answered.
	LinkProbing  LinkState = "probing"
	LinkHealthy  LinkState = "healthy"
	LinkSelected LinkState = "selected"
	// LinkHeld failed but stays open as its Edge's only path.
	LinkHeld LinkState = "held"
	// LinkDraining is replaced and finishes what it carries.
	LinkDraining LinkState = "draining"
	// LinkRetiring has a replacement or a duplicate and closes.
	LinkRetiring LinkState = "retiring"
	LinkFailed   LinkState = "failed"
)

// LinkReason is a reason code and a short explanation.
type LinkReason struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Reason codes of LinkReason.
const (
	ReasonHysteresis       = "hysteresis"
	ReasonLowerPriority    = "lower_priority"
	ReasonSizeProbePending = "size_probe_pending"
	ReasonSizeProbeFailed  = "size_probe_failed"
	// ReasonPreferredTransportFallback is reported only by older versions,
	// which preferred one transport.
	ReasonPreferredTransportFallback = "preferred_transport_fallback"
	ReasonTimeout                    = "timeout"
	ReasonDamped                     = "damped"
	ReasonPolicyRevoked              = "policy_revoked"
	ReasonReplaced                   = "replaced"
	ReasonRenewal                    = "renewal"
	ReasonDuplicate                  = "duplicate"
)

// MTUErrors counts a Link's messages too large for the path, which the
// kernel refused (EMSGSIZE). Packets over
// the network's MTU are dropped before a Link is chosen; the Agent counts
// them as mtu_dropped.
type MTUErrors struct {
	MessageSize uint64    `json:"message_size,omitempty"`
	Last        time.Time `json:"last,omitzero"`
}

// Total is the number of MTU errors.
func (m MTUErrors) Total() uint64 { return m.MessageSize }

// AgentEvent is one entry of an Agent's event log, numbered by Seq from the
// Agent's start.
type AgentEvent struct {
	Seq       uint64    `json:"seq"`
	At        time.Time `json:"at"`
	Kind      string    `json:"kind"`
	NetworkID ID        `json:"network_id,omitempty"`
	EdgeID    ID        `json:"edge_id,omitempty"`
	LinkID    string    `json:"link_id,omitempty"`
	Transport Transport `json:"transport,omitempty"`
	Reason    string    `json:"reason,omitempty"`
}

// Kinds of AgentEvent.
const (
	EventLinkUp          = "link_up"
	EventLinkDown        = "link_down"
	EventLinkSelected    = "link_selected"
	EventLinkDeselected  = "link_deselected"
	EventLinkHeld        = "link_held"
	EventLinkRecovered   = "link_recovered"
	EventEdgeDamped      = "edge_damped"
	EventMTUError        = "mtu_error"
	EventHandshakeFailed = "handshake_failed"
	EventRoutes          = "routes"
	// EventRoutingLoop: the Agent started to drop packets the host routed
	// into a GraphNet interface that would loop; Reason says which.
	EventRoutingLoop = "routing_loop"
)

// MaxReportedEvents bounds the events of one report; the controller keeps
// MaxRetainedEvents of each Agent.
const (
	MaxReportedEvents = 512
	MaxRetainedEvents = 200
)

type AgentReport struct {
	Telemetry       *ProcessTelemetry `json:"telemetry,omitempty"`
	Update          *UpdateStatus     `json:"update,omitempty"`
	Resources       *ResourceUsage    `json:"resources,omitempty"`
	Version         string            `json:"version"`
	AppliedRevision uint64            `json:"applied_revision"`
	RoutingHash     string            `json:"routing_hash,omitempty"`
	ConfigError     string            `json:"config_error,omitempty"`
	RuntimeError    string            `json:"runtime_error,omitempty"`
	Links           []LinkStatus      `json:"links"`
	// LinkState summarises the Agent's routing view; the controller only
	// observes it, for example to show Agents whose view differs.
	LinkState *LinkStateReport `json:"link_state,omitempty"`
	// Counters are data-plane event totals since the Agent started.
	Counters map[string]uint64 `json:"counters,omitempty"`
	// Events are those since the last report on the connection; the
	// controller's status holds the latest of them instead.
	Events []AgentEvent `json:"events,omitempty"`
}

type LinkStateReport struct {
	Revision  uint64               `json:"revision"`
	Origins   map[ID]map[ID]uint64 `json:"origins"` // network -> origin -> sequence
	RouteHash string               `json:"route_hash"`
	Counters  map[string]uint64    `json:"counters"`
	// Routes are the routes the Agent installed, by Network, which RouteHash
	// summarises. An Agent sends them only when RouteHash differs from its
	// last report on the connection; the controller keeps them until then.
	Routes map[ID][]Route `json:"routes,omitempty"`
}
type AgentStatus struct {
	AgentID   ID        `json:"agent_id"`
	Connected bool      `json:"connected"`
	LastSeen  time.Time `json:"last_seen"`
	// ReportedAt advances only when this controller receives a full AgentReport.
	// Revision-only acknowledgements update LastSeen without resampling counters.
	ReportedAt time.Time `json:"reported_at,omitzero"`
	// ReportEpoch changes on every Agent control connection, so clients never
	// calculate rates across reconnects or different controllers' clocks.
	ReportEpoch ID `json:"report_epoch,omitempty"`
	AgentReport
}

// ControlMessage is a versioned envelope carried on an authenticated WebSocket.
// Type is config, config_delta, routes, heartbeat, ack, ack_revision, endpoints,
// update or error. Configuration is immutable
// desired state; ACK describes runtime application, not merely receipt.
type ControlMessage struct {
	Delta     *SnapshotDelta `json:"delta,omitempty"`
	Ack       *RevisionAck   `json:"ack,omitempty"`
	Update    *UpdateRequest `json:"update,omitempty"`
	Type      string         `json:"type"`
	Snapshot  *Snapshot      `json:"snapshot,omitempty"`
	Routes    *RouteUpdate   `json:"routes,omitempty"`
	Report    *AgentReport   `json:"report,omitempty"`
	Endpoints []Endpoint     `json:"endpoints,omitempty"`
	// LinkFeatures, with an Agent's endpoints, states what its Link
	// receiver takes from a later version (wire.LinkFeatures).
	LinkFeatures uint64 `json:"link_features,omitempty"`
	Error        string `json:"error,omitempty"`
	// Live, on any message from the controller, says someone is watching
	// live telemetry: the Agent then reports changed link metrics on every
	// tick rather than every idle report interval. Older Agents ignore it.
	Live bool `json:"live,omitempty"`
}

// ProcessTelemetry is cumulative across link and manager replacements.
// Absence identifies agents using the legacy per-link reporting protocol.
type ProcessTelemetry struct {
	Links []LinkCounters           `json:"links"`
	Down  [len(DownReasons)]uint64 `json:"down"`
	// Events has exactly the keys of EventKinds: controllers up to v0.2.14
	// take no other set.
	Events map[string]uint64 `json:"events"`
	// RoutingLoopEvents counts EventRoutingLoop, a kind added after
	// EventKinds was fixed; older controllers ignore it.
	RoutingLoopEvents uint64 `json:"routing_loop_events,omitempty"`
}

type CounterKey struct {
	NetworkID ID        `json:"network_id"`
	EdgeID    ID        `json:"edge_id"`
	Transport Transport `json:"transport"`
	Accepted  bool      `json:"accepted"`
}

type LinkCounters struct {
	CounterKey
	RX, TX, Dropped, MTUErrors uint64
	// TCP marks counters of Links on kernel TCP connections, which
	// TCPCounters count. Agents up to v0.2.13 send neither.
	TCP         bool `json:",omitempty"`
	TCPCounters TCPCounters
	// Index 1 means selected at enqueue, even if selection changed before completion.
	Probes [2]ProbeCounters
}

var RTTBounds = [...]float64{.001, .005, .01, .025, .05, .1, .2, .3, .5, 1, 2, 5}

type ProbeCounters struct {
	Sent, Success, Timeout, Cancelled, Rejected, Pending uint64
	SumSeconds                                           float64
	Buckets                                              [len(RTTBounds)]uint64
}

func (c *LinkCounters) Add(v LinkCounters) {
	c.CounterKey = v.CounterKey
	c.RX += v.RX
	c.TX += v.TX
	c.Dropped += v.Dropped
	c.MTUErrors += v.MTUErrors
	if v.TCP {
		if c.TCP {
			c.TCPCounters.Add(v.TCPCounters)
		} else {
			c.TCP, c.TCPCounters = true, v.TCPCounters
		}
	}
	for i, b := range v.Probes {
		a := &c.Probes[i]
		a.Sent += b.Sent
		a.Success += b.Success
		a.Timeout += b.Timeout
		a.Cancelled += b.Cancelled
		a.Rejected += b.Rejected
		a.Pending += b.Pending
		a.SumSeconds += b.SumSeconds
		for j, n := range b.Buckets {
			a.Buckets[j] += n
		}
	}
}

// EventKinds are the keys of ProcessTelemetry.Events, as v0.2.13 has them;
// "other" counts every kind not listed. Controllers up to v0.2.14 drop the
// control connection of an Agent whose Events has other keys, so a kind
// added since is counted in a field of its own (RoutingLoopEvents) and the
// list never changes. A zero sample before the first event lets Prometheus
// observe the first increment for each kind.
var EventKinds = [...]string{EventLinkUp, EventLinkDown, EventLinkSelected, EventLinkDeselected, EventLinkHeld, EventLinkRecovered, EventEdgeDamped, EventMTUError, EventHandshakeFailed, EventRoutes, "other"}

var DownReasons = [...]string{"timeout", "probe", "replaced", "rekey", "closed", "other"}

// Reasons an Agent drops a packet read from a GraphNet interface as a loop,
// and the counter of each, LoopCounter.
const (
	// LoopOwnExit: the Agent is the exit of the packet's destination, so it
	// would write the packet back into the interface it was routed into.
	LoopOwnExit = "tun_packet_routed_back_to_own_exit"
	// LoopAgentTraffic: the packet is the Agent's own traffic, to a Link
	// peer, a controller or a STUN server, routed into the interface.
	LoopAgentTraffic = "agent_traffic_routed_into_tun"

	loopCounterPrefix = "loop_dropped_packets/"
)

// LoopCounter names, among an Agent's counters, the packets of network it
// dropped as loops for reason.
func LoopCounter(network ID, reason string) string {
	return loopCounterPrefix + string(network) + "/" + reason
}

// ParseLoopCounter reads a LoopCounter name.
func ParseLoopCounter(name string) (network ID, reason string, ok bool) {
	rest, ok := strings.CutPrefix(name, loopCounterPrefix)
	if !ok {
		return "", "", false
	}
	id, reason, ok := strings.Cut(rest, "/")
	if !ok || ID(id).Validate() != nil || (reason != LoopOwnExit && reason != LoopAgentTraffic) {
		return "", "", false
	}
	return ID(id), reason, true
}

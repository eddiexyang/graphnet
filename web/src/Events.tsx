import type { AgentEvent, Link, Network } from './model'

const kinds: Record<string, string> = {
  link_up: 'Link up',
  link_down: 'Link down',
  link_selected: 'Link selected',
  link_deselected: 'Link deselected',
  link_held: 'Link held',
  link_recovered: 'Link recovered',
  edge_damped: 'Edge damped',
  mtu_error: 'MTU error',
  handshake_failed: 'Handshake failed',
  routes: 'Routes changed',
}

const reasons: Record<string, string> = {
  hysteresis: 'Switch pending',
  lower_priority: 'Lower priority',
  size_probe_pending: 'Size probe pending',
  size_probe_failed: 'Size probe failed',
  preferred_transport_fallback: 'Preferred transport unavailable',
  timeout: 'Timed out',
  damped: 'Damped',
  policy_revoked: 'No longer allowed',
  replaced: 'Replaced',
  renewal: 'Renewed',
  duplicate: 'Duplicate',
}

function since(at?: string) {
  if (!at || at.startsWith('0001')) return undefined
  const seconds = Math.max(0, Math.round((Date.now() - Date.parse(at)) / 1000))
  if (seconds < 60) return `${seconds}s`
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m`
  return `${Math.floor(seconds / 3600)}h ${Math.floor((seconds % 3600) / 60)}m`
}

// LinkHealth shows one end's view of a Link: its state and why, how long it
// has been so, how often its candidate flapped and its MTU errors.
export function LinkHealth({ report }: { report: Link }) {
  const mtu = (report.mtu_errors?.message_size ?? 0) + (report.mtu_errors?.datagram_too_large ?? 0)
  const held = since(report.since)
  return (
    <div className="link-metrics">
      {report.state && (
        <span title={report.reason?.detail}>
          {report.state}
          {report.reason && ` · ${reasons[report.reason.code] ?? report.reason.code}`}
          {held && ` · ${held}`}
        </span>
      )}
      {!!report.flaps && <span>{report.flaps} flaps in 10m</span>}
      {mtu > 0 && (
        <span
          title={`EMSGSIZE ${report.mtu_errors?.message_size ?? 0}, QUIC datagram too large ${report.mtu_errors?.datagram_too_large ?? 0}`}
        >
          {mtu} MTU errors{report.mtu_errors?.last && `, last ${since(report.mtu_errors.last)} ago`}
        </span>
      )}
    </div>
  )
}

// EventTimeline lists events newest first, naming each event's Agent when
// they come from several and its Edge by its nodes.
export function EventTimeline({
  events,
  network,
  agentName,
}: {
  events: (AgentEvent & { agent?: string })[]
  network: Network
  agentName?: (id: string) => string
}) {
  const nodeName = (id: string) => network.nodes.find((n) => n.id === id)?.name ?? id.slice(0, 8)
  const edgeName = (id?: string) => {
    const edge = network.edges.find((e) => e.id === id)
    return edge ? `${nodeName(edge.a)} ↔ ${nodeName(edge.b)}` : undefined
  }
  const shown = [...events].sort((a, b) => Date.parse(b.at) - Date.parse(a.at)).slice(0, 50)
  if (!shown.length) return <p className="muted">No events reported.</p>
  return (
    <ol className="event-timeline">
      {shown.map((e) => (
        <li key={`${e.agent ?? ''}:${e.seq}:${e.at}`}>
          <time dateTime={e.at}>{new Date(e.at).toLocaleTimeString()}</time>
          <strong>{kinds[e.kind] ?? e.kind}</strong>
          <span>
            {[
              e.agent && agentName?.(e.agent),
              edgeName(e.edge_id),
              e.transport?.toUpperCase(),
              e.reason && (reasons[e.reason] ?? e.reason),
            ]
              .filter(Boolean)
              .join(' · ')}
          </span>
        </li>
      ))}
    </ol>
  )
}

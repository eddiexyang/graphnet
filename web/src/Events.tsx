import { useMemo, useState } from 'react'
import type { Edge, Link, Network } from './model'
import {
  eventEndpoints,
  eventTitle,
  filters,
  groupEvents,
  type EventFilter,
  type ReportedEvent,
} from './eventTimeline'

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

const clock = new Intl.DateTimeFormat('en-GB', {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
})
const eventKey = (e: ReportedEvent) => `${e.agent}:${e.seq}:${e.at}`

export function EventTimeline({
  events,
  network,
  edges,
}: {
  events: ReportedEvent[]
  network: Network
  edges: Edge[]
}) {
  const [filter, setFilter] = useState<EventFilter>('All')
  const endpoints = useMemo(() => eventEndpoints(network, edges), [network, edges])
  const groups = groupEvents(events, filter)
  return (
    <>
      <h4 className="event-heading">
        Events
        <select
          aria-label="Filter events"
          value={filter}
          onChange={(e) => setFilter(e.target.value as EventFilter)}
        >
          {filters.map((name) => (
            <option key={name}>{name}</option>
          ))}
        </select>
      </h4>
      {!groups.length ? (
        <p className="muted">{events.length ? 'No matching events.' : 'No events reported.'}</p>
      ) : (
        <ol className="event-timeline">
          {groups.map((group) => {
            const event = group[group.length - 1]
            const detail = [
              event.transport?.toUpperCase(),
              event.reason &&
                (Object.hasOwn(reasons, event.reason) ? reasons[event.reason] : event.reason),
            ]
              .filter(Boolean)
              .join(' · ')
            const row = (
              <span className="event-row" title={event.link_id && `Link ${event.link_id}`}>
                <time dateTime={event.at}>{clock.format(new Date(event.at))}</time>
                <strong>
                  {eventTitle(event.kind)}
                  {group.length > 1 && ` ×${group.length}`}
                </strong>
                <span>{endpoints(event)}</span>
                {detail && <small>{detail}</small>}
              </span>
            )
            return (
              <li key={eventKey(group[0])}>
                {group.length === 1 ? (
                  row
                ) : (
                  <details>
                    <summary>{row}</summary>
                    <ol>
                      {group
                        .slice()
                        .reverse()
                        .map((e) => (
                          <li key={eventKey(e)}>
                            <time dateTime={e.at}>{clock.format(new Date(e.at))}</time>
                            {eventTitle(e.kind)} · #{e.seq}
                          </li>
                        ))}
                    </ol>
                  </details>
                )}
              </li>
            )
          })}
        </ol>
      )}
    </>
  )
}

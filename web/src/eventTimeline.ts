import type { AgentEvent, Edge, Network } from './model'

export type ReportedEvent = AgentEvent & { agent: string }
export const filters = ['All', 'Links', 'Routing', 'Errors'] as const
export type EventFilter = (typeof filters)[number]

const kinds = new Map([
  ['link_up', 'Connection established'],
  ['link_down', 'Connection closed'],
  ['link_selected', 'Link selected'],
  ['link_deselected', 'Link deselected'],
  ['link_held', 'Fallback link retained'],
  ['link_recovered', 'Link recovered'],
  ['edge_damped', 'Edge temporarily suppressed'],
  ['mtu_error', 'MTU error'],
  ['handshake_failed', 'Handshake failed'],
  ['routes', 'Routes updated'],
  ['routing_loop', 'Routing loop: packets dropped'],
])
const errors = new Set(['link_down', 'handshake_failed', 'mtu_error', 'edge_damped', 'routing_loop'])
const routing = new Set(['routes', 'routing_loop'])
export const eventTitle = (kind: string) => kinds.get(kind) ?? kind

// Resolve the peer relative to the reporting agent, including derived edges.
// A deleted edge cannot be identified from today's topology.
export function eventEndpoints(network: Network, edges: Edge[]) {
  const sources = new Map(network.nodes.map((node) => [node.agent_id, node]))
  const names = new Map(network.nodes.map((node) => [node.id, node.name]))
  const byID = new Map(edges.map((edge) => [edge.id, edge]))
  return (event: ReportedEvent) => {
    const source = sources.get(event.agent)
    const from = source?.name ?? event.agent.slice(0, 8)
    if (!event.edge_id) return from
    const edge = byID.get(event.edge_id)
    if (!source || !edge || (edge.a !== source.id && edge.b !== source.id)) {
      return `${from} · Edge ${event.edge_id.slice(0, 8)}`
    }
    const peer = edge.a === source.id ? edge.b : edge.a
    return `${from} → ${names.get(peer) ?? peer.slice(0, 8)}`
  }
}

function matches(kind: string, filter: EventFilter) {
  switch (filter) {
    case 'All':
      return true
    case 'Links':
      return !routing.has(kind) && kinds.has(kind)
    case 'Routing':
      return routing.has(kind)
    case 'Errors':
      return errors.has(kind)
  }
}

function repeated(first: ReportedEvent, next: ReportedEvent) {
  return (
    first.agent === next.agent &&
    first.kind === next.kind &&
    first.network_id === next.network_id &&
    first.edge_id === next.edge_id &&
    first.link_id === next.link_id &&
    first.transport === next.transport &&
    first.reason === next.reason &&
    Date.parse(next.at) - Date.parse(first.at) <= 5000
  )
}

export function groupEvents(events: ReportedEvent[], filter: EventFilter) {
  const ordered = events
    .filter((e) => matches(e.kind, filter))
    .sort((a, b) => Date.parse(a.at) - Date.parse(b.at))
  const groups: ReportedEvent[][] = []
  for (const event of ordered) {
    const last = groups.at(-1)
    if (last && repeated(last[0], event)) last.push(event)
    else groups.push([event])
  }
  return groups.slice(-50).reverse()
}

import ipaddr from 'ipaddr.js'
import { equal } from './equal'
import { effectiveEdges, pruneGroups, type FullMeshGroup, type GroupLink } from './groups'
export { equal }
export type Transport = 'udp' | 'tcp' | 'ws' | 'wss'
export const transports: Transport[] = ['udp', 'tcp', 'ws', 'wss']
export type Endpoint = {
  id: string
  transport: Transport
  url: string
  source: 'manual' | 'interface' | 'observed'
  expires_at?: string
}
export type Agent = {
  update?: { id: string; source: string; asset: { version: string }; created_at: string }
  id: string
  name: string
  public_key: string
  listen_port: number
  revoked: boolean
  endpoints: Endpoint[] | null
  stun_servers?: string[]
  exclude_container_ips?: boolean
}
export type AdvertisedSubnet = {
  prefix: string
  gateway_mode: 'off' | 'route' | 'snat'
  // Added to the path cost when several nodes advertise the prefix.
  metric?: number
}
// SubnetAdvertisement is one node's advertisement of a subnet.
export type SubnetAdvertisement = {
  prefix: string
  node: Node
  gateway_mode: AdvertisedSubnet['gateway_mode']
  metric: number
}
// advertisedSubnets lists the subnets the nodes of network advertise, one
// row per node and subnet: by subnet, IPv4 before IPv6 in address order, so
// the nodes advertising one subnet follow each other, lowest metric first.
// A prefix that does not parse, as a draft may hold, comes last as written.
export function advertisedSubnets(network: Network): SubnetAdvertisement[] {
  type Row = SubnetAdvertisement & { family: number; address: number[]; bits: number }
  const rows: Row[] = network.nodes.flatMap((node) =>
    (node.advertised_subnets ?? []).map((subnet) => {
      const row = {
        prefix: subnet.prefix,
        node,
        gateway_mode: subnet.gateway_mode,
        metric: subnet.metric ?? 0,
        family: 7,
        address: [] as number[],
        bits: 0,
      }
      try {
        const [address, bits] = ipaddr.parseCIDR(subnet.prefix)
        const masked =
          address.kind() === 'ipv4'
            ? ipaddr.IPv4.networkAddressFromCIDR(subnet.prefix)
            : ipaddr.IPv6.networkAddressFromCIDR(subnet.prefix)
        return {
          ...row,
          prefix: `${masked.toString()}/${bits}`,
          family: address.kind() === 'ipv4' ? 4 : 6,
          address: masked.toByteArray(),
          bits,
        }
      } catch {
        return row
      }
    }),
  )
  const compare = (a: Row, b: Row) => {
    if (a.family !== b.family) return a.family - b.family
    for (let i = 0; i < a.address.length; i++)
      if (a.address[i] !== b.address[i]) return a.address[i] - b.address[i]
    if (a.bits !== b.bits) return a.bits - b.bits
    if (a.prefix !== b.prefix) return a.prefix < b.prefix ? -1 : 1
    if (a.metric !== b.metric) return a.metric - b.metric
    return a.node.name < b.node.name ? -1 : a.node.name > b.node.name ? 1 : 0
  }
  return rows.sort(compare).map(({ prefix, node, gateway_mode, metric }) => ({
    prefix,
    node,
    gateway_mode,
    metric,
  }))
}
export type Node = {
  advertised_subnets?: AdvertisedSubnet[]
  id: string
  agent_id: string
  name: string
  client?: boolean
  address: string
  position: { x: number; y: number }
}
export type Edge = {
  id: string
  a: string
  b: string
  weight: number
  enabled: boolean
  transports: Transport[]
  methods: {
    ipv4_direct: boolean
    ipv6_direct: boolean
    hole_punch: boolean
    hole_punch_extension?: boolean
  }
  preferred_candidate?: string
}
export type Network = {
  groups?: FullMeshGroup[]
  group_links?: GroupLink[]
  id: string
  name: string
  cidr: string
  mtu: number
  key_exchange?: string
  cipher: string
  nodes: Node[]
  edges: Edge[]
  equal_cost_paths?: 'lowest-id' | 'ecmp'
  failover_time_ms?: number
  tcp_proxy?: boolean
}
export type ServerEndpoint = {
  id: string
  transport: 'tcp' | 'websocket' | 'grpc' | 'wss'
  url: string
  source: 'manual' | 'interface' | 'observed'
  expires_at?: string
}
export type Controller = {
  update?: { id: string; asset: { version: string }; created_at: string }
  id: string
  name: string
  public_key: string
  endpoints: ServerEndpoint[]
  stun_servers?: string[]
  revoked?: boolean
}
export type State = {
  servers?: Controller[]
  cluster_id?: string
  schema: number
  revision: number
  networks: Network[]
  agents: Agent[]
}
export type Link = {
  network_id: string
  edge_id: string
  link_id: string
  candidate_id: string
  transport: Transport
  remote: string
  local?: string
  observed_local?: string
  healthy: boolean
  active: boolean
  rtt_ms: number
  loss: number
  probe_window?: boolean
  recent_success?: number
  recent_timeout?: number
  rx_bytes: number
  tx_bytes: number
  // state is where the Link stands in its Edge, since since; reason says why
  // it is not selected, is held or failed.
  state?: LinkState
  reason?: { code: string; detail?: string }
  since?: string
  flaps?: number
  mtu_errors?: { message_size?: number; last?: string }
  received?: string
  // accepted marks the end that accepted the Link, which samples RTT only
  // rarely; the dialing end's RTT is current.
  accepted?: boolean
}
export type LinkState =
  | 'dialing'
  | 'handshaking'
  | 'probing'
  | 'healthy'
  | 'selected'
  | 'held'
  | 'draining'
  | 'retiring'
  | 'failed'
export type AgentEvent = {
  seq: number
  at: string
  kind: string
  network_id?: string
  edge_id?: string
  link_id?: string
  transport?: Transport
  reason?: string
}
export function linkRTT(link: Link | undefined): number | undefined {
  // Zero is a Link whose RTT is not measured yet.
  if (!link || !Number.isFinite(link.rtt_ms) || link.rtt_ms <= 0) return undefined
  return link.rtt_ms
}
export function probeLabel(link: Link) {
  if (!link.probe_window) return `${(link.loss * 100).toFixed(1)}% lifetime timeouts`
  const lost = link.recent_timeout ?? 0
  const completed = lost + (link.recent_success ?? 0)
  if (!completed) return '— probe timeouts (2m)'
  return `${((lost * 100) / completed).toFixed(1)}% probe timeouts (2m · ${lost}/${completed})`
}

export function latencyLabel(link: Link | undefined) {
  const rtt = linkRTT(link)
  return rtt === undefined ? 'RTT unknown' : `${rtt.toFixed(1)} ms`
}
export type ResourceUsage = {
  cpu_percent?: number
  logical_cpus: number
  go_memory_bytes: number
  heap_bytes: number
  goroutines: number
  uptime_seconds: number
}
export type AgentUpdateStatus = {
  managed: boolean
  service?: string
  os: string
  arch: string
  request_id?: string
  version?: string
  phase?: string
  error?: string
  updated_at?: string
}
export type AgentStatus = {
  update?: AgentUpdateStatus
  resources?: ResourceUsage
  agent_id: string
  connected: boolean
  last_seen: string
  reported_at?: string
  report_epoch?: string
  version: string
  applied_revision: number
  config_error?: string
  runtime_error?: string
  links: Link[] | null
  link_state?: LinkStateReport
  counters?: Record<string, number>
  // The latest events the controller keeps of the Agent, oldest first.
  events?: AgentEvent[]
}
export type LinkStateReport = {
  revision: number
  origins: Record<string, Record<string, number>> // network -> origin node -> sequence
  route_hash: string
  counters: Record<string, number>
  // The routes the Agent installed, by network; the controller keeps the last
  // ones an Agent sent, as it sends them only when they change.
  routes?: Record<string, InstalledRoute[]>
}
export type InstalledRoute = {
  destination: string
  next_hop: string
  cost: number
  alternates?: string[]
}
export type Snapshot = {
  at: string
  revision: number
  state?: State
  agents: AgentStatus[]
  delta?: Record<string, { events_keep?: number; reuse_routes?: boolean }>
}
export type Rates = Record<string, { rx: number; tx: number }>
export const linkKey = (agent: string, link: string) => `${agent}/${link}`
const reportTime = (status: AgentStatus | undefined) => {
  if (!status?.connected || !status.report_epoch || !status.reported_at) return undefined
  const time = Date.parse(status.reported_at)
  return Number.isFinite(time) && time > 0 ? time : undefined
}
// Liveness ACKs can refresh last_seen while retaining an older counter sample.
// Only complete reports in the same control connection establish a rate.
export function ratesForSnapshot(
  previous: AgentStatus[],
  snapshot: Pick<Snapshot, 'at' | 'agents'>,
  previousRates: Rates,
): Rates {
  const result: Rates = {}
  const now = Date.parse(snapshot.at)
  if (!Number.isFinite(now)) return result
  const before = new Map(previous.map((s) => [s.agent_id, s]))
  for (const s of snapshot.agents) {
    const old = before.get(s.agent_id)
    const time = reportTime(s)
    const oldTime = reportTime(old)
    if (
      time === undefined ||
      oldTime === undefined ||
      !old ||
      s.report_epoch !== old.report_epoch ||
      now - time > 45000
    )
      continue
    const elapsed = (time - oldTime) / 1000
    if (elapsed < 0 || elapsed > 45) continue
    const links = new Map(old.links?.map((l) => [l.link_id, l]))
    for (const l of s.links ?? []) {
      const prev = links.get(l.link_id)
      if (
        !prev ||
        ![l.rx_bytes, l.tx_bytes, prev.rx_bytes, prev.tx_bytes].every(
          (n) => Number.isFinite(n) && n >= 0,
        ) ||
        l.rx_bytes < prev.rx_bytes ||
        l.tx_bytes < prev.tx_bytes
      )
        continue
      const key = linkKey(s.agent_id, l.link_id)
      if (elapsed === 0) {
        if (l.rx_bytes === prev.rx_bytes && l.tx_bytes === prev.tx_bytes && previousRates[key])
          result[key] = previousRates[key]
      } else {
        result[key] = {
          rx: ((l.rx_bytes - prev.rx_bytes) * 8) / elapsed,
          tx: ((l.tx_bytes - prev.tx_bytes) * 8) / elapsed,
        }
      }
    }
  }
  return result
}
// getRandomValues is also available on HTTP management frontends; randomUUID
// requires a secure context. IDs are 128 random bits encoded as lowercase hex.
export const newID = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(16)), (byte) =>
    byte.toString(16).padStart(2, '0'),
  ).join('')
export const rate = (n: number | undefined) =>
  n === undefined
    ? '—'
    : n >= 1e6
      ? `${(n / 1e6).toFixed(1)} Mbps`
      : n >= 1e3
        ? `${(n / 1e3).toFixed(1)} Kbps`
        : `${Math.round(n)} bps`
export const bytes = (n: number) =>
  n >= 1e9
    ? `${(n / 1e9).toFixed(2)} GB`
    : n >= 1e6
      ? `${(n / 1e6).toFixed(1)} MB`
      : n >= 1e3
        ? `${(n / 1e3).toFixed(1)} KB`
        : `${n} B`
export const shortID = (id: string) => id.slice(0, 8)
export function nodeState(
  agent: Agent | undefined,
  status: AgentStatus | undefined,
  live: boolean,
) {
  if (agent?.revoked) return 'Revoked'
  if (!live) return 'Unknown'
  if (!status?.connected) return 'Offline'
  if (status.config_error || status.runtime_error) return 'Error'
  return 'Online'
}
export type EdgeView = {
  state: string
  links: (Link & { agent: string })[]
  active?: Link & { agent: string }
  rx?: number
  tx?: number
}
export function edgeView(
  network: Network,
  edge: Edge,
  statuses: AgentStatus[],
  rates: Rates,
  live: boolean,
): EdgeView {
  const links = statuses.flatMap((s) =>
    (s.links ?? [])
      .filter((l) => l.network_id === network.id && l.edge_id === edge.id)
      .map((l) => ({
        ...l,
        healthy: l.healthy && s.connected,
        active: l.active && s.connected,
        agent: s.agent_id,
      })),
  )
  const active = links.filter((l) => l.active && l.healthy)
  const same = active.length === 2 && active[0].link_id === active[1].link_id
  // Show the dialing end's report: it samples RTT on every heartbeat.
  const chosen =
    active.find((l) => !l.accepted && linkRTT(l) !== undefined) ??
    active.find((l) => linkRTT(l) !== undefined) ??
    active[0]
  const speed = chosen ? rates[linkKey(chosen.agent, chosen.link_id)] : undefined
  return {
    state: !edge.enabled
      ? 'Disabled'
      : !live
        ? 'Unknown'
        : same
          ? 'Connected'
          : active.length
            ? 'Switching'
            : 'Down',
    links,
    active: chosen,
    ...speed,
  }
}
export function removeNode(network: Network, id: string): Network {
  return pruneGroups({
    ...network,
    nodes: network.nodes.filter((n) => n.id !== id),
    edges: network.edges.filter((e) => e.a !== id && e.b !== id),
  })
}
export function createEdge(network: Network, a: string, b: string): Edge | undefined {
  if (
    a === b ||
    !network.nodes.some((n) => n.id === a) ||
    !network.nodes.some((n) => n.id === b) ||
    effectiveEdges(network).some((e) => (e.a === a && e.b === b) || (e.a === b && e.b === a))
  )
    return
  return {
    id: newID(),
    a,
    b,
    weight: 10,
    enabled: true,
    transports: defaultTransports(network),
    methods: { ipv4_direct: true, ipv6_direct: true, hole_punch: false },
  }
}
// defaultTransports are a new Edge's: UDP and TCP, or TCP alone where the TCP
// proxy needs reliable carriers.
export function defaultTransports(network: Network): Transport[] {
  return network.tcp_proxy ? ['tcp'] : ['udp', 'tcp']
}
// unreliableEdges are the Edges allowing UDP, which keep the TCP proxy off.
export function unreliableEdges(network: Network): Edge[] {
  return effectiveEdges(network).filter((e) => e.transports.includes('udp'))
}
export function nextAddress(network: Network) {
  try {
    const [address, bits] = ipaddr.parseCIDR(network.cidr)
    const raw = address.toByteArray()
    const width = raw.length * 8
    const base =
      (raw.reduce((n, b) => (n << 8n) | BigInt(b), 0n) >> BigInt(width - bits)) <<
      BigInt(width - bits)
    const end = base + (1n << BigInt(width - bits))
    const used = new Set(network.nodes.map((n) => ipaddr.parse(n.address).toNormalizedString()))
    for (
      let value = base + (width === 32 && bits >= 31 ? 0n : 1n);
      value < end && value <= base + BigInt(network.nodes.length + 2);
      value++
    ) {
      if (width === 32 && bits <= 30 && value === end - 1n) break
      const bytes = raw.map((_, i) => Number((value >> BigInt((raw.length - i - 1) * 8)) & 255n))
      const candidate = ipaddr.fromByteArray(bytes)
      if (!used.has(candidate.toNormalizedString())) return candidate.toString()
    }
  } catch {
    /* Invalid drafts are validated when saved. */
  }
  return ''
}
export type Draft = { network: Network; base: Network; revision: number }
export function rebase(draft: Draft, state: State): Draft {
  const remote = state.networks.find((n) => n.id === draft.network.id)
  return equal(remote, draft.base) ? { ...draft, revision: state.revision } : draft
}

// An origin re-advertises every 5 min (MaxAge 15 min) and sequences are
// origination times in nanoseconds. Flag either propagation lag behind the
// origin (>25 s) or an unrefreshed copy older than two refresh cycles (11 min).
const lsaLagThreshold = 25e9
const staleLSA = 11 * 60 * 1e9
export type RoutingView = {
  mode: 'controller' | 'link-state'
  origins: number
  missing: string[] // node names whose advertisement this Agent lacks
  stale: string[] // node names whose advertisement this Agent holds too old
}
// hasEnabledEdge reports whether the topology the Agents run, groups and
// group links expanded with their per-pair overrides, enables an edge of
// nodeID.
function hasEnabledEdge(network: Network, nodeID: string): boolean {
  return effectiveEdges(network).some((e) => e.enabled && (e.a === nodeID || e.b === nodeID))
}
// routingView compares one Agent's link-state database with the
// advertisements other connected Agents originate.
export function routingView(
  state: State,
  statuses: AgentStatus[],
  status: AgentStatus,
): RoutingView {
  const report = status.link_state
  if (!report) return { mode: 'controller', origins: 0, missing: [], stale: [] }
  const view: RoutingView = { mode: 'link-state', origins: 0, missing: [], stale: [] }
  const seen = Date.parse(status.last_seen) * 1e6
  for (const network of state.networks) {
    const db = report.origins[network.id]
    if (!db) continue
    const self = network.nodes.find((n) => n.agent_id === status.agent_id)
    if (self && !hasEnabledEdge(network, self.id)) continue
    for (const node of network.nodes) {
      if (node.id === self?.id) continue
      const origin = statuses.find((s) => s.agent_id === node.agent_id)
      const originated = origin?.connected
        ? origin.link_state?.origins[network.id]?.[node.id]
        : undefined
      const held = db[node.id]
      if (held !== undefined) view.origins++
      if (!originated || !hasEnabledEdge(network, node.id)) continue
      if (held === undefined) view.missing.push(node.name)
      else if (originated - held > lsaLagThreshold || seen - held > staleLSA)
        view.stale.push(node.name)
    }
  }
  return view
}

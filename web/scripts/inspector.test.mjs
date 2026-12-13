import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { createServer } from 'vite'

const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
})
after(() => vite.close())
const { default: Topology } = await vite.ssrLoadModule('/src/Topology.tsx')
const { default: Agents } = await vite.ssrLoadModule('/src/Agents.tsx')
const { aggregate, effectiveEdges } = await vite.ssrLoadModule('/src/groups.ts')

const config = { weight: 3, enabled: true, transports: ['tcp'], methods: { ipv4_direct: true } }
const network = {
  id: 'net',
  name: 'Network',
  cidr: '10.42.0.0/24',
  mtu: 1440,
  cipher: 'aes-128-gcm',
  failover_time_ms: 1000,
  nodes: ['A', 'B', 'C', 'D'].map((name, i) => ({
    id: name,
    agent_id: name.toLowerCase(),
    name,
    address: '10.42.0.' + (i + 1),
    position: { x: i * 300, y: 0 },
  })),
  edges: [{ ...config, id: 'regular', a: 'A', b: 'D' }],
  groups: [
    { ...config, id: 'pair', name: 'Pair', members: ['B', 'C'] },
    { ...config, id: 'solo', name: 'Solo', members: ['A'] },
  ],
  group_links: [{ ...config, id: 'bridge', source_group: 'solo', group: 'pair' }],
}
const state = { agents: [], networks: [network], revision: 1 }
const edges = effectiveEdges(network)
const children = edges.filter((e) => e.a === 'A' && e.b !== 'D')
const render = (props = {}) =>
  renderToStaticMarkup(
    createElement(Topology, {
      state,
      network,
      statuses: [],
      rates: {},
      live: true,
      editing: false,
      selection: null,
      ...props,
    }),
  )

test('overview has no duplicate object lists, selections still have details', () => {
  const html = render()
  assert.match(html, /Network details/)
  assert.match(html, /Filter events/)
  assert.doesNotMatch(html, /class="object-list"|Full mesh groups|Group links|Not on canvas/)
  assert.match(render({ selection: { type: 'node', id: 'A' } }), /Node details/)
  assert.match(render({ selection: { type: 'edge', id: 'regular' } }), /Edge details/)
  const link = render({ selection: { type: 'edge', id: 'bridge' } })
  assert.match(link, /Aggregate link/)
  assert.match(link, /Child edges/)
})

test('only empty groups and the links they hide need a toolbar entry', () => {
  const withEmpty = {
    ...network,
    groups: [...network.groups, { ...config, id: 'empty', name: 'Empty', members: [] }],
    group_links: [
      ...network.group_links,
      { ...config, id: 'to-empty', node: 'D', group: 'empty' },
      { ...config, id: 'from-empty', source_group: 'empty', group: 'pair' },
    ],
  }
  const html = render({ network: withEmpty })
  assert.match(html, /Not on canvas/)
  assert.match(html, /value="group:empty"/)
  assert.match(html, /value="link:to-empty"/)
  assert.match(html, /value="link:from-empty"/)
  assert.doesNotMatch(html, /value="group:pair"|value="link:bridge"/)
})

test('network and node timelines resolve ordinary, mesh and group-link events', () => {
  const at = '2026-12-12T13:37:45Z'
  const event = (seq, peer) => ({
    seq,
    at,
    kind: 'link_down',
    reason: 'closed',
    transport: 'tcp',
    network_id: 'net',
    edge_id: edges.find((e) => e.a === peer[0] && e.b === peer[1]).id,
  })
  const statuses = [
    { agent_id: 'a', events: [event(1, 'AD'), event(2, 'AB'), event(3, 'AB')] },
    { agent_id: 'c', events: [event(1, 'BC')] },
  ]
  const html = render({ statuses })
  assert.match(html, /A → D/)
  assert.match(html, /A → B/)
  assert.match(html, /C → B/)
  assert.match(html, /TCP · closed/)
  assert.match(html, /Connection closed ×2/)
  assert.match(html, /<summary>/)
  assert.match(html, /#3/)
  assert.match(html, /#2/)
  assert.match(html, /<time [^>]+>\d\d:\d\d:\d\d<\/time>/)
  const node = render({ statuses, selection: { type: 'node', id: 'A' } })
  assert.match(node, /A → B/)
  assert.doesNotMatch(node, /C → B/)
})

test('both actions on the agents page are primary', () => {
  const html = renderToStaticMarkup(createElement(Agents, { state, statuses: [], live: true }))
  const actions = Array.from(
    html.matchAll(/<button class="primary">.*?<\/svg>([^<]+)<\/button>/g),
    (m) => m[1],
  )
  assert.deepEqual(actions, ['Register key', 'Enroll agent'])
})

test('aggregate labels report state when there is no connected RTT', () => {
  const label = (entries, live = true) => aggregate(network, entries, [], {}, live).label
  assert.equal(label([]), '0 edges')
  assert.equal(label(children), 'Down · 0/2')
  assert.equal(label(children.map((e) => ({ ...e, enabled: false }))), 'Disabled · 0/2')
  assert.equal(label(children, false), 'Unknown · ?/2')
})

test('connected and partial labels respect RTT availability and speed visibility', () => {
  const label = (number, rtt, show = true) => {
    const links = children.slice(0, number).map((e) => ({
      network_id: 'net',
      edge_id: e.id,
      link_id: e.id,
      healthy: true,
      active: true,
      rtt_ms: rtt,
    }))
    const statuses = network.nodes.map((n) => ({
      agent_id: n.agent_id,
      connected: true,
      links: links.filter((l, i) => n.id === 'A' || n.id === children[i].b),
    }))
    const rates = Object.fromEntries(links.map((l) => ['a/' + l.link_id, { rx: 1000, tx: 2000 }]))
    return aggregate(network, children, statuses, rates, true, show).label
  }
  assert.equal(label(1, undefined, false), 'Partial · 1/2')
  assert.equal(label(2, undefined, false), 'Connected · 2/2')
  assert.equal(label(2, undefined), '6.0 Kbps · Connected · 2/2')
  assert.equal(label(1, 3.25), '3.0 Kbps · max 3.3 ms · 1/2')
  assert.equal(label(2, 0.04, false), 'max 0.0 ms · 2/2')
  // Zero is an RTT not measured yet.
  assert.equal(label(2, 0, false), 'Connected · 2/2')
})

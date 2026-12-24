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
const { advertisedSubnets } = await vite.ssrLoadModule('/src/model.ts')
const { default: Topology } = await vite.ssrLoadModule('/src/Topology.tsx')

const node = (name, i, advertised_subnets) => ({
  id: name,
  agent_id: name.toLowerCase(),
  name,
  address: '10.42.0.' + (i + 1),
  position: { x: i * 300, y: 0 },
  advertised_subnets,
})
const network = {
  id: 'net',
  name: 'Network',
  cidr: '10.42.0.0/24',
  mtu: 1430,
  cipher: 'aes-128-gcm',
  nodes: [
    node('hz3', 0, [
      { prefix: '192.168.10.0/24', gateway_mode: 'route', metric: 20 },
      { prefix: 'fd00:1::/64', gateway_mode: 'off' },
    ]),
    node('hkg2', 1, [
      { prefix: '0.0.0.0/0', gateway_mode: 'snat' },
      { prefix: '192.168.10.7/24', gateway_mode: 'route', metric: 5 },
    ]),
    node('client', 2, undefined),
    node('draft', 3, [{ prefix: '10.1.0.0/33', gateway_mode: 'off' }]),
  ],
  edges: [],
}

test('every advertisement, by subnet, nodes of one subnet together by metric', () => {
  const rows = advertisedSubnets(network).map((r) => [
    r.prefix,
    r.node.name,
    r.gateway_mode,
    r.metric,
  ])
  assert.deepEqual(rows, [
    ['0.0.0.0/0', 'hkg2', 'snat', 0],
    // A prefix with host bits is the subnet it names.
    ['192.168.10.0/24', 'hkg2', 'route', 5],
    ['192.168.10.0/24', 'hz3', 'route', 20],
    ['fd00:1::/64', 'hz3', 'off', 0],
    // A draft's prefix that does not parse comes last, as written.
    ['10.1.0.0/33', 'draft', 'off', 0],
  ])
})

test('a network without advertisements has none, and no node addresses', () => {
  const plain = { ...network, nodes: network.nodes.map((n) => ({ ...n, advertised_subnets: [] })) }
  assert.deepEqual(advertisedSubnets(plain), [])
})

const render = (n) =>
  renderToStaticMarkup(
    createElement(Topology, {
      state: { agents: [], networks: [n], revision: 1 },
      network: n,
      statuses: [],
      rates: {},
      live: true,
      editing: false,
      selection: null,
    }),
  )

test('network details show which nodes advertise which subnets', () => {
  const html = render(network)
  assert.match(html, /Network details/)
  assert.match(html, /Advertised subnets <span class="count">5<\/span>/)
  const table = html.slice(html.indexOf('<table class="subnet-table">'), html.indexOf('</table>'))
  for (const row of [
    ['0.0.0.0/0', 'hkg2', 'SNAT', '0'],
    ['192.168.10.0/24', 'hkg2', 'Routing', '5'],
    ['192.168.10.0/24', 'hz3', 'Routing', '20'],
    ['fd00:1::/64', 'hz3', 'Off', '0'],
  ])
    assert.match(
      table,
      new RegExp(
        `<code>${row[0]}</code></td><td><button type="button" class="link">${row[1]}</button></td><td>${row[2]}</td><td>${row[3]}</td>`,
      ),
    )
  // Node addresses are not advertisements.
  assert.doesNotMatch(table, /10\.42\.0\./)
})

test('network details say when no node advertises a subnet', () => {
  const html = render({
    ...network,
    nodes: network.nodes.map((n) => ({ ...n, advertised_subnets: [] })),
  })
  assert.match(html, /No node advertises a subnet\./)
  assert.doesNotMatch(html, /subnet-table/)
})

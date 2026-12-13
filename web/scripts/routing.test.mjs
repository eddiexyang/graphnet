import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createServer } from 'vite'

const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
})
after(() => vite.close())
const { routingView } = await vite.ssrLoadModule('/src/model.ts')
const { effectiveEdges, internalEdges, setOverride } = await vite.ssrLoadModule('/src/groups.ts')

const group = {
  id: 'g',
  name: 'Pair',
  members: ['a', 'b'],
  transports: ['udp'],
  methods: { ipv4_direct: true },
}
const network = (overrides) => ({
  id: 'net',
  name: 'Network',
  nodes: ['a', 'b'].map((id) => ({ id, agent_id: id, name: id })),
  edges: [],
  groups: [{ ...group, overrides }],
})
const status = (id, origins) => ({
  agent_id: id,
  connected: true,
  last_seen: new Date().toISOString(),
  link_state: { origins: { net: origins } },
})
const now = Date.now() * 1e6

test('a pair the administrator disabled is not reported missing', () => {
  const [base] = internalEdges(group, true)
  const disabled = network(setOverride(group, base, { ...base, enabled: false }))
  assert.deepEqual(
    effectiveEdges(disabled).map((e) => e.enabled),
    [false],
  )
  const state = { networks: [disabled] }
  const statuses = [status('a', { a: now }), status('b', { b: now })]
  const view = routingView(state, statuses, statuses[0])
  assert.deepEqual(view.missing, [])

  // Enabled, b's advertisement is missing from a's database.
  const enabled = { networks: [network(undefined)] }
  assert.deepEqual(routingView(enabled, statuses, statuses[0]).missing, ['b'])
})

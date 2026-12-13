import assert from 'node:assert/strict'
import { after, test } from 'node:test'
import { createServer } from 'vite'

const vite = await createServer({
  server: { middlewareMode: true, hmr: false, watch: null },
  optimizeDeps: { noDiscovery: true },
})
after(() => vite.close())
const { edgeView, latencyLabel } = await vite.ssrLoadModule('/src/model.ts')

const network = { id: 'net', nodes: [], edges: [] }
const edge = { id: 'e', a: 'A', b: 'B', enabled: true }
const link = (extra) => ({
  network_id: 'net',
  edge_id: 'e',
  link_id: 'l',
  healthy: true,
  active: true,
  rtt_ms: 0,
  ...extra,
})
const view = (a, b) =>
  edgeView(
    network,
    edge,
    [
      { agent_id: 'a', connected: true, links: [link(a)] },
      { agent_id: 'b', connected: true, links: [link(b)] },
    ],
    {},
    true,
  )

test('shows the dialing end, which samples RTT on every heartbeat', () => {
  for (const [first, second] of [
    [{ accepted: true, rtt_ms: 80 }, { rtt_ms: 12 }],
    [{ rtt_ms: 12 }, { accepted: true, rtt_ms: 80 }],
  ]) {
    const v = view(first, second)
    assert.equal(v.state, 'Connected')
    assert.equal(v.active.rtt_ms, 12)
  }
})

test('falls back to the accepting end, and shows an unmeasured RTT as unknown', () => {
  assert.equal(view({ accepted: true, rtt_ms: 80 }, { rtt_ms: 0 }).active.rtt_ms, 80)
  const unmeasured = view({ accepted: true }, {})
  assert.equal(latencyLabel(unmeasured.active), 'RTT unknown')
})

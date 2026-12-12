import assert from 'node:assert/strict'
import test from 'node:test'
import { restoreSnapshot } from '../src/snapshot.ts'

const event = (seq) => ({ seq, kind: 'link_up', at: new Date(seq * 1000).toISOString() })
const agent = { agent_id: 'a', report_epoch: 'e1', links: [], connected: true }
const routes = { net: [{ destination: 'peer', next_hop: 'gw', cost: 1 }] }
const prior = {
  ...agent,
  events: [event(1), event(2)],
  link_state: { revision: 1, route_hash: 'x', routes },
}
const current = {
  ...agent,
  links: [{ rx_bytes: 10 }],
  link_state: { revision: 2, route_hash: 'x' },
}
const frame = (agents, delta) => ({
  at: '2026-12-12T01:00:00Z',
  revision: 3,
  agents,
  ...(delta && { delta }),
})

test('full frames on first load, legacy streams and reconnect replace all retained data', () => {
  for (const previous of [[], [prior]]) {
    const incoming = { ...frame([agent]), state: { revision: 3 } }
    assert.deepEqual(restoreSnapshot(previous, incoming), incoming)
  }
  assert.deepEqual(restoreSnapshot([prior], frame([])), frame([]))
  const restart = { ...agent, report_epoch: 'e2', events: [event(1)] }
  assert.deepEqual(restoreSnapshot([prior], frame([restart])), frame([restart]))
})

test('each reconstructed snapshot matches the full frame, even as history rolls over', () => {
  const before = structuredClone(prior)
  const unchanged = frame([current], { a: { events_keep: 2, reuse_routes: true } })
  const stable = restoreSnapshot([prior], unchanged)
  const next = { ...current, events: prior.events, link_state: { ...current.link_state, routes } }
  assert.deepEqual(stable, frame([next]))
  assert.equal(stable.agents[0].events, prior.events)
  assert.equal(stable.agents[0].link_state.routes, routes)
  const added = { ...current, events: [event(3)] }
  const rolled = restoreSnapshot(
    stable.agents,
    frame([added], { a: { events_keep: 1, reuse_routes: true } }),
  )
  assert.deepEqual(rolled, frame([{ ...next, events: [event(2), event(3)] }]))
  assert.deepEqual(before, prior)
  assert.equal(current.link_state.routes, undefined)
  assert.deepEqual(added.events, [event(3)])
})

test('inheritance is explicit per field and per agent, independent of agent order', () => {
  const other = { ...agent, agent_id: 'b', events: [event(5)] }
  const next = { ...agent, link_state: { route_hash: 'new' } }
  const incoming = frame([other, next], { a: { events_keep: 2 } })
  assert.deepEqual(
    restoreSnapshot([prior], incoming),
    frame([other, { ...next, events: prior.events }]),
  )
  assert.deepEqual(
    restoreSnapshot([prior], frame([current], { a: { reuse_routes: true } })),
    frame([{ ...current, link_state: { ...current.link_state, routes } }]),
  )
  const replacement = { ...next, link_state: { route_hash: 'z', routes: { other: [] } } }
  assert.deepEqual(restoreSnapshot([prior], frame([replacement])), frame([replacement]))
})

test('lost or inconsistent baselines reject the whole delta for a full reconnect', () => {
  const delta = frame([current], { a: { events_keep: 2, reuse_routes: true } })
  for (const previous of [
    [],
    [agent],
    [{ ...prior, report_epoch: 'e2' }],
    [{ ...prior, events: [event(1)] }],
    [{ ...prior, link_state: { ...prior.link_state, route_hash: 'other' } }],
    [{ ...prior, link_state: current.link_state }],
  ]) {
    assert.throws(() => restoreSnapshot(previous, delta))
  }
  for (const keep of [-1, 0, 1.5, 3]) {
    assert.throws(() => restoreSnapshot([prior], frame([agent], { a: { events_keep: keep } })))
  }
})

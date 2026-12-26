import assert from 'node:assert/strict'
import test from 'node:test'
import { eventEndpoints, eventTitle, groupEvents } from '../src/eventTimeline.ts'

const event = (ms, fields = {}) => ({
  agent: 'a',
  seq: ms,
  at: new Date(ms).toISOString(),
  kind: 'link_up',
  network_id: 'net',
  edge_id: 'e',
  link_id: 'l',
  transport: 'tcp',
  ...fields,
})
const counts = (events, filter = 'All') => groupEvents(events, filter).map((g) => g.length)

test('group from the earliest event for at most five seconds, newest groups first', () => {
  const input = [event(5001), event(0), event(5000), event(2000)]
  assert.deepEqual(counts(input), [1, 3])
  assert.equal(input[0].seq, 5001)
  for (const key of ['agent', 'network_id', 'edge_id', 'link_id', 'kind', 'reason', 'transport']) {
    assert.deepEqual(counts([event(1), event(2, { [key]: 'different' }), event(3)]), [1, 1, 1], key)
  }
})

test('filters precede folding and route totals must match', () => {
  const routes = {
    kind: 'routes',
    reason: '8 routes',
    edge_id: undefined,
    link_id: undefined,
    transport: undefined,
  }
  const input = [
    event(1, routes),
    event(2),
    event(3, routes),
    event(4, { ...routes, reason: '9 routes' }),
  ]
  assert.deepEqual(counts(input), [1, 1, 1, 1])
  assert.deepEqual(counts(input, 'Routing'), [1, 2])
  assert.deepEqual(counts(input, 'Links'), [1])
  const errors = ['link_down', 'handshake_failed', 'mtu_error', 'edge_damped']
  const all = [...errors, 'link_up', 'routes', 'new_kind'].map((kind, i) => event(i, { kind }))
  assert.deepEqual(
    groupEvents(all, 'Errors')
      .flat()
      .map((e) => e.kind),
    errors.reverse(),
  )
  assert.equal(eventTitle('new_kind'), 'new_kind')
})

test('limit applies to groups, not individual records', () => {
  const events = Array.from({ length: 120 }, (_, i) =>
    event(i, { link_id: String(Math.floor(i / 2)) }),
  )
  const groups = groupEvents(events, 'All')
  assert.equal(groups.length, 50)
  assert.deepEqual(
    groups[0].map((e) => e.seq),
    [118, 119],
  )
  assert.equal(groups.at(-1)[0].seq, 20)
})

test('names start with the reporter and deleted edges never get a guessed endpoint', () => {
  const label = eventEndpoints(
    {
      nodes: [
        { id: 'one', agent_id: 'a', name: 'A' },
        { id: 'two', agent_id: 'b', name: 'B' },
      ],
    },
    [{ id: 'e', a: 'one', b: 'two' }],
  )
  assert.equal(label(event(1)), 'A → B')
  assert.equal(label(event(1, { agent: 'b' })), 'B → A')
  assert.equal(label(event(1, { edge_id: '123456789' })), 'A · Edge 12345678')
  assert.equal(label(event(1, { agent: 'gone-agent', edge_id: undefined })), 'gone-age')
})

test('a routing loop is a routing event and an error, with a title that says what happened', () => {
  const loop = event(1, {
    kind: 'routing_loop',
    edge_id: undefined,
    link_id: undefined,
    transport: undefined,
    reason: "the host routed the Agent's own traffic into this network's interface: it is dropped",
  })
  assert.equal(eventTitle('routing_loop'), 'Routing loop: packets dropped')
  assert.deepEqual(counts([loop], 'Routing'), [1])
  assert.deepEqual(counts([loop], 'Errors'), [1])
  assert.deepEqual(counts([loop], 'Links'), [])
})

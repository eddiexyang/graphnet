import type { AgentStatus, Snapshot } from './model'

// The agent list is always complete. Only fields named in delta may be
// inherited, so removing an agent, its history or its routes cannot resurrect it.
export function restoreSnapshot(previous: AgentStatus[], incoming: Snapshot): Snapshot {
  const { delta, ...snapshot } = incoming
  if (!Array.isArray(snapshot.agents)) throw new Error('Missing agent list')
  if (!delta) return snapshot
  const before = new Map(previous.map((s) => [s.agent_id, s]))
  snapshot.agents = snapshot.agents.map((agent) => {
    const patch = delta[agent.agent_id]
    if (!patch) return agent
    const old = before.get(agent.agent_id)
    if (!old?.report_epoch || old.report_epoch !== agent.report_epoch) {
      throw new Error('Missing report baseline')
    }
    const result = { ...agent }
    const keep = patch.events_keep
    if (keep !== undefined) {
      if (!Number.isInteger(keep) || keep <= 0 || !old.events || keep > old.events.length) {
        throw new Error('Missing event history')
      }
      result.events =
        keep === old.events.length && !agent.events?.length
          ? old.events
          : old.events.slice(-keep).concat(agent.events ?? [])
    }
    if (patch.reuse_routes) {
      const current = agent.link_state
      const prior = old.link_state
      if (!prior?.routes || !current?.route_hash || current.route_hash !== prior.route_hash) {
        throw new Error('Missing route table')
      }
      result.link_state = { ...current, routes: prior.routes }
    }
    return result
  })
  return snapshot
}

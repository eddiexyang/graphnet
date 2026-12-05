import { useState } from 'react'
import { Modal, Field, ErrorBox, NumberInput, useConfirm } from './components'
import { defaultTransports, newID, transports, type Edge, type Network } from './model'
import {
  coveredEdges,
  internalEdges,
  pruneGroups,
  topologyError,
  type FullMeshGroup,
  type GroupLink,
} from './groups'

export function ConnectionPolicy({
  value,
  change,
  tcpProxy,
}: {
  value: Pick<Edge, 'transports' | 'methods'>
  change: (patch: Partial<Pick<Edge, 'transports' | 'methods'>>) => void
  tcpProxy?: boolean
}) {
  return (
    <>
      <h4>Allowed transports</h4>
      <div className="checks">
        {transports.map((t) => (
          <label className="check" key={t}>
            <input
              type="checkbox"
              checked={value.transports.includes(t)}
              disabled={tcpProxy && t === 'udp' && !value.transports.includes(t)}
              title={
                tcpProxy && t === 'udp'
                  ? 'The TCP proxy allows only reliable transports'
                  : undefined
              }
              onChange={(e) =>
                change({
                  transports: e.target.checked
                    ? [...value.transports, t]
                    : value.transports.filter((v) => v !== t),
                })
              }
            />
            {t.toUpperCase()}
          </label>
        ))}
      </div>
      <h4>Connection methods</h4>
      {(
        [
          ['ipv4_direct', 'IPv4 direct'],
          ['ipv6_direct', 'IPv6 direct'],
          ['hole_punch', 'NAT hole punching'],
          ['hole_punch_extension', 'NAT hole punching extension'],
        ] as const
      ).map(([key, label]) => (
        <label className="check" key={key}>
          <input
            type="checkbox"
            checked={!!value.methods[key]}
            disabled={key === 'hole_punch_extension' && !value.methods.hole_punch}
            onChange={(e) =>
              change({
                methods: {
                  ...value.methods,
                  [key]: e.target.checked,
                  ...(key === 'hole_punch' && !e.target.checked
                    ? { hole_punch_extension: false }
                    : {}),
                },
              })
            }
          />
          {label}
        </label>
      ))}
    </>
  )
}
export type GroupEditorTarget =
  | { kind: 'group'; id?: string }
  | { kind: 'link'; id?: string; node?: string; sourceGroup?: string; group?: string }
export default function GroupEditor({
  network,
  target,
  save,
  close,
}: {
  network: Network
  target: GroupEditorTarget
  save: (n: Network) => void
  close: () => void
}) {
  const defaults = {
    transports: defaultTransports(network),
    methods: { ipv4_direct: true, ipv6_direct: true, hole_punch: false },
  }
  const [group, setGroup] = useState<FullMeshGroup>(
    () =>
      network.groups?.find((g) => g.id === target.id) ?? {
        id: newID(),
        name: 'Full mesh',
        weight: 1,
        members: [],
        ...defaults,
      },
  )
  const [link, setLink] = useState<GroupLink>(
    () =>
      network.group_links?.find((l) => l.id === target.id) ?? {
        id: newID(),
        ...(target.kind === 'link' && target.sourceGroup
          ? { source_group: target.sourceGroup }
          : { node: target.kind === 'link' ? (target.node ?? '') : '' }),
        group: target.kind === 'link' ? (target.group ?? '') : '',
        weight: 10,
        enabled: true,
        ...defaults,
      },
  )
  const [error, setError] = useState('')
  const [invalidWeight, setInvalidWeight] = useState(false)
  const confirm = useConfirm()
  const value = target.kind === 'group' ? group : link
  const submit = async () => {
    if (invalidWeight) return
    if (
      !value.transports.length ||
      !Object.entries(value.methods).some(([k, v]) => k !== 'hole_punch_extension' && v)
    ) {
      setError('Select at least one transport and connection method.')
      return
    }
    if (
      target.kind === 'link' &&
      ((link.source_group
        ? !network.groups?.some((g) => g.id === link.source_group)
        : !network.nodes.some((n) => n.id === link.node)) ||
        !Number.isInteger(link.weight) ||
        link.weight < 1 ||
        link.weight > 4294967295)
    ) {
      setError('Choose a node or group and a valid positive routing weight.')
      return
    }
    const weight = value.weight ?? 1
    if (!Number.isInteger(weight) || weight < 1 || weight > 4294967295) {
      setError('Choose a valid positive routing weight.')
      return
    }
    let updated = { ...network }
    if (target.kind === 'group')
      updated.groups = [...(network.groups ?? []).filter((g) => g.id !== group.id), group]
    else
      updated.group_links = [...(network.group_links ?? []).filter((l) => l.id !== link.id), link]
    // Membership edits drop overrides for pairs that no longer exist.
    updated = pruneGroups(updated)
    // Bound expansion before calculating conflicts for large drafts.
    const count = (updated.groups ?? []).reduce(
      (n, g) => n + (g.members.length * (g.members.length - 1)) / 2,
      0,
    )
    if (count > 100000) {
      setError('Expanded topology exceeds 100,000 edges.')
      return
    }
    const conflicts = coveredEdges(updated)
    const ids = new Set(conflicts.map((e) => e.id))
    updated = { ...updated, edges: updated.edges.filter((e) => !ids.has(e.id)) }
    const issue = topologyError(updated)
    if (issue) {
      setError(issue)
      return
    }
    if (
      conflicts.length &&
      !(await confirm({
        title: 'Replace individual edges?',
        message: `Replace ${conflicts.length} existing individual edge(s) with these shared connection settings?`,
        confirmLabel: 'Replace',
        danger: true,
      }))
    )
      return
    save(updated)
    close()
  }
  return (
    <Modal
      title={
        target.kind === 'group'
          ? 'Full mesh group'
          : link.source_group
            ? 'Group-to-group link'
            : 'Node-to-group link'
      }
      close={close}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault()
          void submit()
        }}
      >
        {error && <ErrorBox>{error}</ErrorBox>}
        {target.kind === 'group' ? (
          <>
            <Field label="Group ID">
              <code className="mono" style={{ wordBreak: 'break-all', userSelect: 'all' }}>
                {group.id}
              </code>
            </Field>
            <Field label="Group name">
              <input
                value={group.name}
                maxLength={128}
                required
                onChange={(e) => setGroup({ ...group, name: e.target.value })}
              />
            </Field>
            <Field label="Routing weight">
              <NumberInput
                required
                min={1}
                max={4294967295}
                value={group.weight ?? 1}
                onChange={(weight) => setGroup({ ...group, weight })}
                onInvalid={setInvalidWeight}
              />
            </Field>
            <h4>Members · {group.members.length}</h4>
            <div className="mesh-members">
              {network.nodes.map((n) => {
                const occupied = network.groups?.some(
                  (g) => g.id !== group.id && g.members.includes(n.id),
                )
                return (
                  <label className="check" key={n.id}>
                    <input
                      type="checkbox"
                      disabled={occupied}
                      checked={group.members.includes(n.id)}
                      onChange={(e) =>
                        setGroup({
                          ...group,
                          members: e.target.checked
                            ? [...group.members, n.id]
                            : group.members.filter((id) => id !== n.id),
                        })
                      }
                    />
                    {n.name}
                    {n.client ? ' (client)' : ''}
                    {occupied ? ' (grouped)' : ''}
                  </label>
                )
              })}
            </div>
            <div className="mesh-note">
              {internalEdges(group, true, network).length} internal edges · Weight{' '}
              {group.weight ?? 1}
            </div>
          </>
        ) : (
          <>
            <Field label="From">
              <select
                required
                value={
                  link.source_group
                    ? `group:${link.source_group}`
                    : link.node
                      ? `node:${link.node}`
                      : ''
                }
                onChange={(e) => {
                  const [kind, id] = e.target.value.split(':')
                  const { node: _node, source_group: _group, ...rest } = link
                  setLink(kind === 'group' ? { ...rest, source_group: id } : { ...rest, node: id })
                }}
              >
                <option value="">Choose node or group</option>
                {!!network.groups?.length && (
                  <optgroup label="Groups">
                    {network.groups.map((g) => (
                      <option key={g.id} value={`group:${g.id}`} disabled={g.id === link.group}>
                        {g.name}
                      </option>
                    ))}
                  </optgroup>
                )}
                <optgroup label="Nodes">
                  {network.nodes.map((n) => (
                    <option key={n.id} value={`node:${n.id}`}>
                      {n.name}
                    </option>
                  ))}
                </optgroup>
              </select>
            </Field>
            <Field label="Full mesh group">
              <select
                required
                value={link.group}
                onChange={(e) => setLink({ ...link, group: e.target.value })}
              >
                <option value="">Choose group</option>
                {network.groups?.map((g) => (
                  <option
                    key={g.id}
                    value={g.id}
                    disabled={
                      g.id === link.source_group || (!!link.node && g.members.includes(link.node))
                    }
                  >
                    {g.name}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Routing weight">
              <NumberInput
                required
                min={1}
                max={4294967295}
                value={link.weight}
                onChange={(weight) => {
                  if (weight !== undefined) setLink({ ...link, weight })
                }}
                onInvalid={setInvalidWeight}
              />
            </Field>
            <label className="check">
              <input
                type="checkbox"
                checked={link.enabled}
                onChange={(e) => setLink({ ...link, enabled: e.target.checked })}
              />
              Enable link
            </label>
          </>
        )}
        <ConnectionPolicy
          value={value}
          tcpProxy={network.tcp_proxy}
          change={(patch) =>
            target.kind === 'group'
              ? setGroup({ ...group, ...patch })
              : setLink({ ...link, ...patch })
          }
        />
        <footer>
          <button type="button" onClick={close}>
            Cancel
          </button>
          <button className="primary" type="submit" disabled={invalidWeight}>
            Apply to draft
          </button>
        </footer>
      </form>
    </Modal>
  )
}

import { useEffect, useState } from 'react'
import { request, errorText, APIError } from './api'
import { ErrorBox, Field, Modal } from './components'
import type { Agent, AgentStatus, State } from './model'

type Release = { version: string; os: string; arch: string; size: number }

async function postUpdateWithRetry(
  path: string,
  csrf: string,
  body: Record<string, unknown>,
): Promise<State | undefined> {
  let revision = (await request<State>('/state')).revision
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      return await request<State>(path, {
        method: 'POST',
        csrf,
        revision,
        body,
      })
    } catch (e) {
      if (
        !(e instanceof APIError) ||
        e.status !== 409 ||
        e.message !== 'configuration changed; reload and retry' ||
        attempt === 2
      )
        throw e
      revision = (await request<State>('/state')).revision
    }
  }
  return undefined
}

export default function AgentUpdate({
  agent,
  status,
  csrf,
  updated,
  close,
}: {
  agent: Agent
  status?: AgentStatus
  csrf: string
  updated: (s: State) => void
  close: () => void
}) {
  const [source, setSource] = useState('server')
  const [release, setRelease] = useState<Release>()
  const [checking, setChecking] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const current = status?.update
  const working = current?.phase === 'downloading' || current?.phase === 'installing'
  const eligible = status?.connected && current?.managed
  const os = current?.os
  const arch = current?.arch

  useEffect(() => {
    if (!eligible || !os || !arch) return
    let active = true
    setChecking(true)
    setError('')
    void request<Release>(
      `/updates/latest?os=${encodeURIComponent(os)}&arch=${encodeURIComponent(arch)}`,
    )
      .then((next) => {
        if (active) setRelease(next)
      })
      .catch((e) => {
        if (active) setError(errorText(e))
      })
      .finally(() => {
        if (active) setChecking(false)
      })
    return () => {
      active = false
    }
  }, [eligible, os, arch])

  return (
    <Modal title={`Update ${agent.name}`} close={close}>
      {error && <ErrorBox>{error}</ErrorBox>}
      <dl>
        <dt>Current version</dt>
        <dd>{status?.version || 'Unknown'}</dd>
        <dt>Latest release</dt>
        <dd>{checking ? 'Checking…' : release?.version || 'Unavailable'}</dd>
        <dt>Platform</dt>
        <dd>{current ? `${current.os}/${current.arch}` : 'Unknown'}</dd>
        <dt>Status</dt>
        <dd>{current?.phase || 'Ready'}</dd>
      </dl>
      {current?.error && <ErrorBox>{current.error}</ErrorBox>}
      {!eligible && (
        <ErrorBox>Agent must be online and installed with graphnet agent service.</ErrorBox>
      )}
      <Field label="Download source">
        <select
          value={source}
          onChange={(e) => setSource(e.target.value)}
          disabled={busy || working}
        >
          <option value="server">Server downloads and caches</option>
          <option value="github">Agent downloads from GitHub</option>
        </select>
      </Field>
      <div className="actions">
        <button type="button" onClick={close}>
          Close
        </button>
        <button
          className="primary"
          disabled={
            !eligible ||
            !release ||
            checking ||
            busy ||
            working ||
            release.version === status?.version
          }
          onClick={async () => {
            setBusy(true)
            setError('')
            try {
              const next = await postUpdateWithRetry(`/agents/${agent.id}/update`, csrf, {
                source,
                version: release!.version,
              })
              if (next) updated(next)
              close()
            } catch (e) {
              setError(errorText(e))
            } finally {
              setBusy(false)
            }
          }}
        >
          {busy ? 'Queuing…' : 'Update and restart'}
        </button>
      </div>
    </Modal>
  )
}

export function UpdateAllAgents({
  agents,
  statuses,
  csrf,
  updated,
  close,
}: {
  agents: Agent[]
  statuses: AgentStatus[]
  csrf: string
  updated: (s: State) => void
  close: () => void
}) {
  const [source, setSource] = useState('server')
  const [latestVersion, setLatestVersion] = useState('')
  const [checking, setChecking] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  const managed = agents
    .filter((a) => !a.revoked)
    .map((agent) => ({ agent, status: statuses.find((s) => s.agent_id === agent.id) }))
    .filter(({ status }) => status?.connected && status.update?.managed)
  const firstPlatform = managed[0]?.status?.update

  useEffect(() => {
    if (!firstPlatform?.os || !firstPlatform?.arch) return
    let active = true
    setChecking(true)
    setError('')
    void request<Release>(
      `/updates/latest?os=${encodeURIComponent(firstPlatform.os)}&arch=${encodeURIComponent(firstPlatform.arch)}`,
    )
      .then((next) => {
        if (active) setLatestVersion(next.version)
      })
      .catch((e) => {
        if (active) setError(errorText(e))
      })
      .finally(() => {
        if (active) setChecking(false)
      })
    return () => {
      active = false
    }
  }, [firstPlatform?.os, firstPlatform?.arch])

  const inProgress = managed.filter(
    ({ status }) =>
      status?.update?.phase === 'downloading' || status?.update?.phase === 'installing',
  )
  const candidates = managed.filter(
    ({ status }) =>
      status?.update?.phase !== 'downloading' &&
      status?.update?.phase !== 'installing' &&
      (!latestVersion || status?.version !== latestVersion),
  )

  return (
    <Modal title="Update all agents" close={close}>
      {error && <ErrorBox>{error}</ErrorBox>}
      <dl>
        <dt>Latest release</dt>
        <dd>{checking ? 'Checking…' : latestVersion || 'Unavailable'}</dd>
        <dt>Online managed agents</dt>
        <dd>{managed.length}</dd>
        <dt>Ready to update</dt>
        <dd>{candidates.length}</dd>
        {inProgress.length > 0 && (
          <>
            <dt>Already updating</dt>
            <dd>{inProgress.length}</dd>
          </>
        )}
      </dl>
      <Field label="Download source">
        <select value={source} onChange={(e) => setSource(e.target.value)} disabled={busy}>
          <option value="server">Server downloads and caches</option>
          <option value="github">Agent downloads from GitHub</option>
        </select>
      </Field>
      <div className="actions">
        <button type="button" onClick={close}>
          Close
        </button>
        <button
          className="primary"
          disabled={checking || busy || !latestVersion || candidates.length === 0}
          onClick={async () => {
            setBusy(true)
            setError('')
            try {
              const next = await postUpdateWithRetry('/agents/update', csrf, {
                source,
                version: latestVersion,
              })
              if (next) updated(next)
              close()
            } catch (e) {
              setError(errorText(e))
            } finally {
              setBusy(false)
            }
          }}
        >
          {busy
            ? 'Queuing…'
            : `Update ${candidates.length} agent${candidates.length === 1 ? '' : 's'}`}
        </button>
      </div>
    </Modal>
  )
}

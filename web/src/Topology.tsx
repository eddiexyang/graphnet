import GroupEditor, { ConnectionPolicy, type GroupEditorTarget } from './GroupEditor'
import {
  effectiveEdges,
  internalEdges,
  pruneGroups,
  topologyError,
  childEdges,
  coveredEdges,
  linkSource,
  linkSources,
  setOverride,
  type EdgeOwner,
  type GroupLink,
  aggregate,
  connectionConflicts,
  individualConnection,
} from './groups'
import { Fragment, lazy, Suspense, useCallback, useEffect, useMemo, useRef, useState } from 'react'
import {
  ReactFlow,
  useReactFlow,
  useNodesInitialized,
  useStore,
  useNodesState,
  Background,
  Controls,
  Handle,
  Position,
  ConnectionMode,
  type NodeProps,
  type Node as FlowNode,
} from '@xyflow/react'
import {
  Server,
  Plus,
  Settings2,
  Cable,
  MousePointer2,
  Globe2,
  Maximize2,
  Minimize2,
  Scan,
} from 'lucide-react'
import { useAgentLocations } from './globe/useAgentLocations'
import { FloatingEdge, FloatingConnection, LineConnection } from './FloatingEdge'
import { planAnchors, groupFrameDimensions } from './edgeGeometry'
import { planRoutes, planLabels, type LineStyle } from './edgeRouting'
import { activePath } from './activePath'
import { ResourceDetails } from './Resources'
import { EventTimeline, LinkHealth } from './Events'
import { Badge, Field, NumberInput, useConfirm } from './components'
import { connectionViews, endpointParts } from './connections'
import {
  type State,
  type AdvertisedSubnet,
  type Network,
  type AgentStatus,
  type Rates,
  type Edge,
  nodeState,
  latencyLabel,
  probeLabel,
  edgeView,
  createEdge,
  newID,
  removeNode,
  bytes,
  rate,
  shortID,
  transports,
  defaultTransports,
  unreliableEdges,
  advertisedSubnets,
} from './model'
export type Selection =
  { type: 'node' | 'edge'; id: string } | { type: 'path'; id: string; target: string } | null

// Fit new graph membership, and keep a fitted view fitted when the canvas
// resizes, as when a notice appears above it. A view the user panned or zoomed
// stays where it is until the fit-view control fits it again.
// A fitted graph fills the canvas but for a thin margin; the default leaves a
// tenth of it empty on each side.
const fitOptions = { padding: 0.03 }

function FitLayout({ count, follow }: { count: number; follow: { current: boolean } }) {
  const { fitView } = useReactFlow()
  const initialized = useNodesInitialized()
  const width = useStore((s) => s.width)
  const height = useStore((s) => s.height)
  const fitted = useRef({ count: 0, size: '' })
  useEffect(() => {
    if (!initialized || !count || !width || !height) return
    const size = `${width}x${height}`
    const last = fitted.current
    if (last.count === count && (last.size === size || !follow.current)) return
    const task = requestAnimationFrame(() => {
      fitted.current = { count, size }
      follow.current = true
      void fitView(fitOptions)
    })
    return () => cancelAnimationFrame(task)
  }, [fitView, follow, initialized, width, height, count])
  return null
}

type GraphNode = FlowNode<
  {
    name: string
    address: string
    state: string
    connecting: boolean
    path: boolean
    summary?: string
  },
  'agent' | 'meshGroup'
>
function AgentNode({ data, isConnectable }: NodeProps<GraphNode>) {
  return (
    <div
      className={`graph-node ${data.state.toLowerCase()} ${data.connecting ? 'connect-mode' : ''} ${data.path ? 'active-path-node' : ''}`}
    >
      <Handle
        id="surface"
        type="source"
        position={Position.Top}
        className="node-connect-surface"
        isConnectable={isConnectable}
      />
      <Handle
        id="target"
        type="target"
        position={Position.Top}
        className="node-hidden-target"
        isConnectable={isConnectable}
      />
      <div className="node-content">
        <div className="node-icon">
          <Server size={18} />
        </div>
        <div>
          <strong>{data.name}</strong>
          <span>{data.address}</span>
        </div>
        <i className="node-dot" title={data.state} />
      </div>
    </div>
  )
}
function MeshGroupNode({ data, isConnectable }: NodeProps<GraphNode>) {
  return (
    <div className={`mesh-group-boundary ${data.path ? 'focused' : ''}`}>
      <Handle
        id="surface"
        type="source"
        position={Position.Top}
        className="node-connect-surface"
        isConnectable={isConnectable}
      />
      <Handle
        id="target"
        type="target"
        position={Position.Top}
        className="node-hidden-target"
        isConnectable={isConnectable}
      />
      <div className="mesh-group-caption">
        <strong>{data.name}</strong>
        <span>{data.summary}</span>
      </div>
    </div>
  )
}
const nodeTypes = { agent: AgentNode, meshGroup: MeshGroupNode }
const edgeTypes = { floating: FloatingEdge }
const NetworkGlobe = lazy(() => import('./globe/NetworkGlobe'))
// useTouch reports a touch screen as the primary pointer, which has no
// modifier keys and pinches to zoom.
function useTouch() {
  const query = '(pointer: coarse)'
  const [touch, setTouch] = useState(
    () => typeof window !== 'undefined' && (window.matchMedia?.(query).matches ?? false),
  )
  useEffect(() => {
    const media = window.matchMedia?.(query)
    if (!media) return
    const update = () => setTouch(media.matches)
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [])
  return touch
}
export default function Topology({
  state,
  network,
  statuses,
  rates,
  live,
  editing,
  selection,
  select,
  change,
  addNode,
  addEdge,
  onInvalidChange,
}: {
  state: State
  network: Network
  statuses: AgentStatus[]
  rates: Rates
  live: boolean
  editing: boolean
  selection: Selection
  select: (s: Selection) => void
  change: (network: Network) => void
  addNode: () => void
  addEdge: () => void
  onInvalidChange?: (invalid: boolean) => void
}) {
  const confirm = useConfirm()
  const touch = useTouch()
  // Numeric fields report their validity here so Save stays disabled while a
  // box holds an empty or malformed value.
  const [invalidFields, setInvalidFields] = useState<Record<string, boolean>>({})
  const markInvalid = useCallback((key: string, bad: boolean) => {
    setInvalidFields((previous) => {
      if (!!previous[key] === bad) return previous
      const next = { ...previous }
      if (bad) next[key] = true
      else delete next[key]
      return next
    })
  }, [])
  const invalid = Object.keys(invalidFields).length > 0
  useEffect(() => {
    onInvalidChange?.(invalid)
  }, [invalid, onInvalidChange])
  useEffect(() => () => onInvalidChange?.(false), [onInvalidChange])
  const [fullscreen, setFullscreen] = useState(false)
  const [labelSizes, setLabelSizes] = useState(new Map<string, { width: number; height: number }>())
  const onLabelSize = useCallback((id: string, size: { width: number; height: number }) => {
    setLabelSizes((previous) => {
      const old = previous.get(id)
      if (old?.width === size.width && old.height === size.height) return previous
      return new Map(previous).set(id, size)
    })
  }, [])
  const fullscreenButton = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (!fullscreen) return
    const previousOverflow = document.body.style.overflow
    document.body.style.overflow = 'hidden'
    const escape = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !document.querySelector('dialog[open]')) {
        event.preventDefault()
        setFullscreen(false)
        fullscreenButton.current?.focus()
      }
    }
    window.addEventListener('keydown', escape)
    return () => {
      document.body.style.overflow = previousOverflow
      window.removeEventListener('keydown', escape)
    }
  }, [fullscreen])
  const [scope, setScope] = useState<{ kind: 'group' | 'link'; id: string } | null>(null)
  const [groupEditor, setGroupEditor] = useState<GroupEditorTarget | null>(null)
  const allEdges = useMemo(() => effectiveEdges(network), [network])
  // Empty groups have no frame to click, nor can their links be drawn.
  const emptyGroups = (network.groups ?? []).filter((g) => !g.members.length)
  const emptyIDs = new Set(emptyGroups.map((g) => g.id))
  const scopeGroup =
    scope?.kind === 'group' ? network.groups?.find((g) => g.id === scope.id) : undefined
  const scopeLink =
    scope?.kind === 'link' ? network.group_links?.find((l) => l.id === scope.id) : undefined
  const scopedEdges = scopeGroup
    ? internalEdges(scopeGroup, false, network)
    : scopeLink
      ? childEdges(network, scopeLink)
      : undefined
  const scopeMembers = new Set(
    scopeGroup?.members ??
      (scopeLink
        ? [
            ...linkSources(network, scopeLink),
            ...(network.groups?.find((g) => g.id === scopeLink.group)?.members ?? []),
          ]
        : network.nodes.map((n) => n.id)),
  )
  const displayEdges = scopedEdges ?? [
    ...network.edges,
    ...(network.group_links ?? []).map((l) => ({ ...l, a: linkSource(l), b: l.group })),
  ]
  const globeNetwork = useMemo(
    () => ({ ...network, groups: [], group_links: [], edges: allEdges }),
    [network, allEdges],
  )

  const enter = (kind: 'group' | 'link', id: string) => {
    setScope({ kind, id })
    select(null)
  }
  useEffect(() => {
    setScope(null)
    setGroupEditor(null)
  }, [network.id])
  useEffect(() => {
    if (scope && !scopeGroup && !scopeLink) setScope(null)
  }, [scope, scopeGroup, scopeLink])
  const [showSpeeds, setShowSpeeds] = useState(() => {
    try {
      return localStorage.getItem('graphnet:show-speeds') !== 'false'
    } catch {
      return true
    }
  })
  const chooseShowSpeeds = (show: boolean) => {
    setShowSpeeds(show)
    try {
      localStorage.setItem('graphnet:show-speeds', String(show))
    } catch {
      /* Browsing without storage remains supported. */
    }
  }
  const [showWeights, setShowWeights] = useState(() => {
    try {
      return localStorage.getItem('graphnet:show-weights') === 'true'
    } catch {
      return false
    }
  })
  const chooseShowWeights = (show: boolean) => {
    setShowWeights(show)
    try {
      localStorage.setItem('graphnet:show-weights', String(show))
    } catch {
      /* Browsing without storage remains supported. */
    }
  }
  const [viewStyle, setViewStyle] = useState<LineStyle | 'globe'>(() => {
    try {
      const saved = localStorage.getItem('graphnet:line-style')
      return saved === 'globe' || saved === 'bezier' ? saved : 'line'
    } catch {
      return 'line'
    }
  })
  const lineStyle = viewStyle === 'globe' ? 'line' : viewStyle
  const chooseLineStyle = (style: LineStyle | 'globe') => {
    if (style === 'globe' && scope) {
      setScope(null)
      select(null)
    }
    setViewStyle(style)
    try {
      localStorage.setItem('graphnet:line-style', style)
    } catch {
      /* Browsing without storage remains supported. */
    }
  }
  const [connecting, setConnecting] = useState(false)
  const [dragging, setDragging] = useState(false)
  const connected = useRef(false)
  useEffect(() => {
    setConnecting(false)
  }, [editing, network.id])
  const connect = async (source: string, target: string) => {
    if (!editing) return
    const groups = network.groups?.filter((g) => g.id === source || g.id === target) ?? []
    if (groups.length === 2 || groups.length === 1) {
      const existing = (network.group_links ?? []).find((l) =>
        groups.length === 2
          ? (l.source_group === source && l.group === target) ||
            (l.source_group === target && l.group === source)
          : !l.source_group &&
            l.group === groups[0].id &&
            l.node === (source === groups[0].id ? target : source),
      )
      if (existing) {
        select({ type: 'edge', id: existing.id })
        return
      }
      const newLink: GroupLink =
        groups.length === 2
          ? {
              id: newID(),
              source_group: source,
              group: target,
              weight: 10,
              enabled: true,
              transports: defaultTransports(network),
              methods: { ipv4_direct: true, ipv6_direct: true, hole_punch: false },
            }
          : {
              id: newID(),
              node: source === groups[0].id ? target : source,
              group: groups[0].id,
              weight: 10,
              enabled: true,
              transports: defaultTransports(network),
              methods: { ipv4_direct: true, ipv6_direct: true, hole_punch: false },
            }
      if (
        groups.length === 1 &&
        (groups[0].members.includes(newLink.node!) ||
          !network.nodes.some((n) => n.id === newLink.node))
      ) {
        return
      }
      let updated = pruneGroups({
        ...network,
        group_links: [...(network.group_links ?? []), newLink],
      })
      const covered = coveredEdges(updated)
      if (covered.length) {
        if (
          !(await confirm({
            title: 'Replace existing edges?',
            message: `Replace ${covered.length} existing explicit edge(s) covered by this group link?`,
            confirmLabel: 'Replace',
            danger: true,
          }))
        )
          return
        const drop = new Set(covered.map((e) => e.id))
        updated = { ...updated, edges: updated.edges.filter((e) => !drop.has(e.id)) }
      }
      if (topologyError(updated)) return
      change(updated)
      select({ type: 'edge', id: newLink.id })
      return
    }
    const conflicts = connectionConflicts(network, source, target)
    if (
      conflicts.length &&
      !(await confirm({
        title: 'Replace group link?',
        message:
          'Replace the conflicting group link(s) and all their child edges with this individual edge?',
        confirmLabel: 'Replace',
        danger: true,
      }))
    )
      return
    const updated = individualConnection(network, source, target, true)
    if (!updated) return
    const edge = createEdge(updated, source, target)
    if (edge) {
      const nextNet = { ...updated, edges: [...updated.edges, edge] }
      if (topologyError(nextNet)) return
      change(nextNet)
      select({ type: 'edge', id: edge.id })
    }
  }
  const validConnection = ({ source, target }: { source: string | null; target: string | null }) =>
    !!source &&
    !!target &&
    ((source !== target &&
      !!network.groups?.some((g) => g.id === source) &&
      !!network.groups?.some((g) => g.id === target)) ||
      network.groups?.some(
        (g) =>
          (g.id === source || g.id === target) &&
          !g.members.includes(g.id === source ? target : source) &&
          network.nodes.some((n) => n.id === (g.id === source ? target : source)),
      ) ||
      !!createEdge({ ...network, group_links: [] }, source, target))

  const path = useMemo(
    () =>
      selection?.type === 'path'
        ? activePath(network, selection.id, selection.target, state, statuses, live)
        : undefined,
    [network, selection, state, statuses, live],
  )
  const selectNode = (id: string, multiple = false) => {
    if (selection?.type === 'path') {
      if (id === selection.id) select({ type: 'node', id: selection.target })
      else if (id === selection.target) select({ type: 'node', id: selection.id })
      else select(multiple ? { ...selection, target: id } : { type: 'node', id })
    } else if (selection?.type === 'node') {
      select(
        selection.id === id
          ? null
          : multiple
            ? { type: 'path', id: selection.id, target: id }
            : { type: 'node', id },
      )
    } else select({ type: 'node', id })
  }
  const status = useMemo(() => new Map(statuses.map((s) => [s.agent_id, s])), [statuses])
  const desiredNodes = useMemo<GraphNode[]>(
    () =>
      network.nodes
        .filter((n) => scopeMembers.has(n.id))
        .map((n) => ({
          id: n.id,
          type: 'agent',
          position: n.position,
          selected:
            selection?.type === 'path'
              ? selection.id === n.id || selection.target === n.id
              : selection?.type === 'node' && selection.id === n.id,
          data: {
            connecting,
            path: path?.nodes.includes(n.id) ?? false,
            name: n.name,
            address: n.address,
            state: nodeState(
              state.agents.find((a) => a.id === n.agent_id),
              status.get(n.agent_id),
              live,
            ),
          },
          ariaLabel: `${n.name}, ${n.address}`,
        })),
    [network, selection, state, statuses, status, live, connecting, path, scope],
  )
  const [nodes, setNodes, applyNodeChanges] = useNodesState<GraphNode>([])
  const followFit = useRef(true)
  // flow is the canvas, for the fit-view button a touch screen shows in the
  // toolbar in place of the canvas controls.
  const flow = useRef<{ fitView: (options: typeof fitOptions) => unknown } | null>(null)
  useEffect(() => {
    setNodes((previous) => {
      const byID = new Map(previous.map((node) => [node.id, node]))
      // Retain React Flow's measured dimensions and interaction metadata while
      // reconciling the domain model. Only positions belong to desired state.
      return desiredNodes.map((node) => ({ ...byID.get(node.id), ...node }))
    })
  }, [desiredNodes, setNodes])
  const groupNodes: GraphNode[] = scope
    ? []
    : (network.groups ?? []).flatMap((g) => {
        const members = nodes.filter((n) => g.members.includes(n.id))
        if (!members.length) return []
        const x = Math.min(...members.map((n) => n.position.x)) - 30,
          y = Math.min(...members.map((n) => n.position.y)) - 70
        const width =
          Math.max(...members.map((n) => n.position.x + (n.measured?.width ?? 198))) - x + 30
        const height =
          Math.max(...members.map((n) => n.position.y + (n.measured?.height ?? 64))) - y + 30
        return [
          {
            id: g.id,
            type: 'meshGroup' as const,
            position: { x, y },
            ...groupFrameDimensions(width, height),
            style: { width, height },
            zIndex: -10,
            draggable: false,
            selectable: false,
            data: {
              name: g.name,
              summary: aggregate(
                network,
                internalEdges(g, false, network),
                statuses,
                rates,
                live,
                showSpeeds,
              ).label,
              address: '',
              state: '',
              connecting,
              path: internalEdges(g, false, network).some((e) => path?.edges.includes(e.id)),
            },
          },
        ]
      })
  const flowNodes = [...groupNodes, ...nodes]
  const geometryKey = JSON.stringify(
    flowNodes.map((n) => [
      n.id,
      n.position.x,
      n.position.y,
      n.width ?? n.measured?.width,
      n.height ?? n.measured?.height,
    ]),
  )
  const edgeKey = JSON.stringify(displayEdges.map((e) => [e.id, e.a, e.b]))
  const geometry = useMemo(() => {
    const rectangles = new Map(
      flowNodes.map((n) => [
        n.id,
        {
          ...n.position,
          width: n.width ?? n.measured?.width ?? 198,
          height: n.height ?? n.measured?.height ?? 64,
        },
      ]),
    )
    const anchors = planAnchors(rectangles, displayEdges)
    return {
      rectangles,
      anchors,
      routes: planRoutes(
        new Map([...rectangles].filter(([id]) => !network.groups?.some((g) => g.id === id))),
        displayEdges,
        anchors,
        dragging,
        lineStyle,
      ),
    }
  }, [geometryKey, edgeKey, dragging, lineStyle])
  // A group link's member edges at the selected node: selecting a member
  // shows that member's own edges rather than the whole link.
  const memberEdges = (id: string, node: string) => {
    const link = !scope ? network.group_links?.find((l) => l.id === id) : undefined
    return link ? childEdges(network, link).filter((c) => c.a === node || c.b === node) : []
  }
  const focus = new Set(
    (viewStyle === 'globe' ? allEdges : displayEdges)
      .filter((e) =>
        selection?.type === 'node'
          ? e.a === selection.id ||
            e.b === selection.id ||
            memberEdges(e.id, selection.id).length > 0
          : selection?.type === 'path'
            ? path?.edges.includes(e.id) ||
              (!scope &&
                network.group_links?.some(
                  (l) =>
                    l.id === e.id &&
                    childEdges(network, l).some((child) => path?.edges.includes(child.id)),
                ))
            : selection?.type === 'edge' && e.id === selection.id,
      )
      .map((e) => e.id),
  )
  const labelScale = scope ? 0.5 : 1
  const labels = useMemo(
    () =>
      planLabels(
        geometry.routes,
        new Map(
          [...geometry.rectangles].filter(([id]) => !network.groups?.some((g) => g.id === id)),
        ),
        labelScale,
        labelSizes,
      ),
    [geometry, labelScale, labelSizes],
  )
  const edges = displayEdges.map((e) => {
    const members = selection?.type === 'node' ? memberEdges(e.id, selection.id) : []
    // One member edge stands for itself; several are summarized among
    // themselves.
    const single = members.length === 1 ? members[0] : undefined
    const link = !scope && !single ? network.group_links?.find((l) => l.id === e.id) : undefined
    const summary = link
      ? aggregate(
          network,
          members.length ? members : childEdges(network, link),
          statuses,
          rates,
          live,
          showSpeeds,
        )
      : undefined
    const view = edgeView(network, single ?? e, statuses, rates, live)
    if (summary) view.state = summary.state
    const focused = focus.has(e.id)
    return {
      id: e.id,
      source: e.a,
      target: e.b,
      selected: selection?.type === 'edge' && selection.id === e.id,
      type: 'floating',
      sourceHandle: 'surface',
      targetHandle: 'target',
      data: {
        open: () => select({ type: 'edge', id: e.id }),
        anchors: geometry.anchors.get(e.id)!,
        route: geometry.routes.get(e.id)!,
        labelPoint: labels.get(e.id)!,
        labelScale,
        onLabelSize,
        focused,
      },
      zIndex: focused ? 100 : 0,
      label: summary
        ? `${summary.label}${showWeights ? ` · Weight ${(single ?? e).weight}` : ''}`
        : editing
          ? `Weight ${(single ?? e).weight}`
          : view.state === 'Connected'
            ? `${view.active!.transport.toUpperCase()} · ${latencyLabel(view.active)}${showSpeeds ? ` · ↑ ${rate(view.tx)} ↓ ${rate(view.rx)}` : ''}${showWeights ? ` · Weight ${(single ?? e).weight}` : ''}`
            : showWeights
              ? `${view.state} · Weight ${(single ?? e).weight}`
              : view.state,
      style: {
        stroke: focused ? '#087b66' : '#91a3a0',
        strokeWidth: focused ? 3.5 : 1.8,
        strokeDasharray: view.state === 'Connected' ? undefined : '5 5',
      },
      labelStyle: { fill: '#35514b', fontSize: 11 },
      labelBgStyle: { fill: '#fff' },
      labelBgPadding: [8, 5] as [number, number],
      labelBgBorderRadius: 5,
      ariaLabel: `Edge ${network.nodes.find((n) => n.id === e.a)?.name} to ${network.nodes.find((n) => n.id === e.b)?.name}`,
    }
  })
  const node =
    selection?.type === 'node' ? network.nodes.find((n) => n.id === selection.id) : undefined
  const selectedGroupLink =
    selection?.type === 'edge' ? network.group_links?.find((l) => l.id === selection.id) : undefined
  const selectedGroupLinkEdges = selectedGroupLink
    ? childEdges(network, selectedGroupLink)
    : undefined
  const selectedGroupLinkSummary = selectedGroupLinkEdges
    ? aggregate(network, selectedGroupLinkEdges, statuses, rates, live)
    : undefined
  const edge =
    selection?.type === 'edge' && !selectedGroupLink
      ? allEdges.find((e) => e.id === selection.id)
      : undefined
  const derivedOwner: EdgeOwner | undefined = edge
    ? (network.groups?.find((g) =>
        internalEdges(g, false, network).some((e) => e.id === edge.id),
      ) ?? network.group_links?.find((l) => childEdges(network, l).some((e) => e.id === edge.id)))
    : undefined
  const sharedEdge =
    derivedOwner &&
    ('members' in derivedOwner
      ? internalEdges(derivedOwner, true, network)
      : childEdges(network, derivedOwner, true)
    ).find((e) => e.id === edge!.id)
  const overridden = !!derivedOwner?.overrides?.some(
    (o) => (o.a === edge!.a && o.b === edge!.b) || (o.a === edge!.b && o.b === edge!.a),
  )
  const scopeSummary = scopedEdges
    ? aggregate(network, scopedEdges, statuses, rates, live)
    : undefined
  const agent = node ? state.agents.find((a) => a.id === node.agent_id) : undefined
  const agentStatus = node ? status.get(node.agent_id) : undefined
  const connections = edge
    ? connectionViews(network, edge, edgeView(network, edge, statuses, rates, live).links)
    : []
  const geographyAgents = useMemo(() => {
    const ids = new Set(network.nodes.map((node) => node.agent_id))
    return state.agents.filter((agent) => ids.has(agent.id))
  }, [state.agents, network.nodes])
  const geography = useAgentLocations(
    geographyAgents,
    viewStyle === 'globe' || selection?.type === 'node',
  )
  const nodeGeography = node ? geography.data?.agents[node.agent_id] : undefined
  // Derived edges are stored as per-pair overrides on their group or group link.
  const updateOwner = (owner: EdgeOwner, overrides: EdgeOwner['overrides']) =>
    change(
      'members' in owner
        ? {
            ...network,
            groups: network.groups?.map((g) => (g.id === owner.id ? { ...g, overrides } : g)),
          }
        : {
            ...network,
            group_links: network.group_links?.map((l) =>
              l.id === owner.id ? { ...l, overrides } : l,
            ),
          },
    )
  const updateEdge = (patch: Partial<Edge>) =>
    edge &&
    (derivedOwner && sharedEdge
      ? updateOwner(derivedOwner, setOverride(derivedOwner, sharedEdge, { ...edge, ...patch }))
      : change({
          ...network,
          edges: network.edges.map((e) => (e.id === edge.id ? { ...e, ...patch } : e)),
        }))
  const updateGroupLink = (id: string, patch: Partial<GroupLink>) =>
    change({
      ...network,
      group_links: (network.group_links ?? []).map((l) => (l.id === id ? { ...l, ...patch } : l)),
    })
  return (
    <div className="workspace">
      {groupEditor && (
        <GroupEditor
          key={JSON.stringify(groupEditor)}
          network={network}
          target={groupEditor}
          save={change}
          close={() => setGroupEditor(null)}
        />
      )}
      <section
        className={`canvas-card${fullscreen ? ' canvas-fullscreen' : ''}`}
        aria-label="Network topology"
      >
        <div className="canvas-toolbar">
          {scope && (
            <button
              onClick={() => {
                setScope(null)
                select(null)
              }}
            >
              ← Network
            </button>
          )}
          {editing && (
            <div className="actions" role="group" aria-label="Editing tools">
              <button
                aria-label="Move nodes"
                aria-pressed={!connecting}
                onClick={() => setConnecting(false)}
              >
                <MousePointer2 size={14} />
                Move
              </button>
              <button
                aria-label="Connect nodes"
                aria-pressed={connecting}
                onClick={() => setConnecting(true)}
              >
                <Cable size={14} />
                Connect
              </button>
              <button onClick={() => setGroupEditor({ kind: 'group' })}>Add group</button>
              <button
                disabled={!network.groups?.length}
                onClick={() => setGroupEditor({ kind: 'link' })}
              >
                Group link
              </button>
              <button onClick={addNode}>
                <Plus size={14} />
                Add node
              </button>
              <button onClick={addEdge} disabled={network.nodes.length < 2}>
                <Cable size={14} />
                Add edge
              </button>
            </div>
          )}
          {viewStyle !== 'globe' && !scope && emptyGroups.length > 0 && (
            <select
              aria-label="Not on canvas"
              value=""
              onChange={(event) => {
                const [kind, id] = event.target.value.split(':')
                if (kind === 'group') enter('group', id)
                else select({ type: 'edge', id })
              }}
            >
              <option value="" disabled>
                Not on canvas
              </option>
              {emptyGroups.map((g) => (
                <option key={g.id} value={`group:${g.id}`}>
                  {g.name} (empty)
                </option>
              ))}
              {network.group_links
                ?.filter((l) => emptyIDs.has(l.group) || emptyIDs.has(linkSource(l)))
                .map((l) => (
                  <option key={l.id} value={`link:${l.id}`}>
                    {l.source_group
                      ? network.groups?.find((g) => g.id === l.source_group)?.name
                      : network.nodes.find((n) => n.id === l.node)?.name}
                    {' → '}
                    {network.groups?.find((g) => g.id === l.group)?.name}
                  </option>
                ))}
            </select>
          )}
          <div className="drawing-control">
            {viewStyle !== 'globe' && (
              <button aria-pressed={showSpeeds} onClick={() => chooseShowSpeeds(!showSpeeds)}>
                Show speeds
              </button>
            )}
            {viewStyle !== 'globe' && (
              <button aria-pressed={showWeights} onClick={() => chooseShowWeights(!showWeights)}>
                Show weights
              </button>
            )}
            <button
              ref={fullscreenButton}
              className="icon"
              aria-label={fullscreen ? 'Exit fullscreen' : 'Enter fullscreen'}
              title={fullscreen ? 'Exit fullscreen (Esc)' : 'Enter fullscreen'}
              aria-pressed={fullscreen}
              onClick={() => setFullscreen((value) => !value)}
            >
              {fullscreen ? <Minimize2 size={16} /> : <Maximize2 size={16} />}
            </button>
            {touch && viewStyle !== 'globe' && (
              <button
                className="icon"
                aria-label="Fit view"
                title="Fit view"
                onClick={() => {
                  followFit.current = true
                  void flow.current?.fitView(fitOptions)
                }}
              >
                <Scan size={16} />
              </button>
            )}
            <span>Drawing</span>
            <div className="drawing-switch" role="group" aria-label="Line drawing">
              <button aria-pressed={viewStyle === 'line'} onClick={() => chooseLineStyle('line')}>
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M3 13 13 3"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                  />
                </svg>
                Line
              </button>
              <button
                aria-pressed={viewStyle === 'bezier'}
                onClick={() => chooseLineStyle('bezier')}
              >
                <svg width="16" height="16" viewBox="0 0 16 16" fill="none" aria-hidden="true">
                  <path
                    d="M3 13C3 3 13 13 13 3"
                    stroke="currentColor"
                    strokeWidth="1.5"
                    strokeLinecap="round"
                  />
                </svg>
                Bezier
              </button>
              <button aria-pressed={viewStyle === 'globe'} onClick={() => chooseLineStyle('globe')}>
                <Globe2 size={16} />
                3D
              </button>
            </div>
          </div>
        </div>
        <div className="canvas">
          {viewStyle === 'globe' ? (
            <Suspense fallback={<div className="canvas-empty">Loading 3D view…</div>}>
              <NetworkGlobe
                key={network.id}
                network={globeNetwork}
                state={state}
                statuses={statuses}
                live={live}
                locations={geography.data}
                error={geography.error}
                retry={geography.retry}
                selection={selection}
                select={select}
                selectNode={selectNode}
                focusedEdges={[...focus]}
                pathNodes={path?.nodes ?? []}
                connecting={editing && connecting}
                connect={connect}
              />
            </Suspense>
          ) : (
            <ReactFlow
              nodes={flowNodes}
              edges={edges}
              nodeTypes={nodeTypes}
              edgeTypes={edgeTypes}
              connectionLineComponent={lineStyle === 'line' ? LineConnection : FloatingConnection}
              connectionMode={ConnectionMode.Loose}
              connectOnClick={false}
              isValidConnection={validConnection}
              nodesDraggable={editing && !connecting}
              nodesConnectable={editing}
              edgesReconnectable={false}
              deleteKeyCode={null}
              onNodeDragStart={() => setDragging(true)}
              onNodeDragStop={() => setDragging(false)}
              onNodeClick={(event, n) =>
                n.type === 'meshGroup'
                  ? enter('group', n.id)
                  : // On a touch screen selection is sticky: a second node
                    // shows the path, a third replaces the second.
                    selectNode(n.id, touch || event.ctrlKey || event.metaKey)
              }
              onNodeContextMenu={(event, n) => {
                if (event.ctrlKey && n.type !== 'meshGroup') {
                  event.preventDefault()
                  selectNode(n.id, true)
                }
              }}
              onEdgeClick={(_, e) => select({ type: 'edge', id: e.id })}
              onPaneClick={() => select(null)}
              onNodesChange={(changes) => {
                applyNodeChanges(
                  changes.filter(
                    (c) => !('id' in c) || !network.groups?.some((g) => g.id === c.id),
                  ),
                )
                if (!editing) return
                const positions = new Map(
                  changes.flatMap((c) =>
                    c.type === 'position' && c.position ? [[c.id, c.position] as const] : [],
                  ),
                )
                if (positions.size)
                  change({
                    ...network,
                    nodes: network.nodes.map((n) =>
                      positions.has(n.id) ? { ...n, position: positions.get(n.id)! } : n,
                    ),
                  })
              }}
              onConnectStart={() => {
                connected.current = false
              }}
              onConnect={(connection) => {
                connected.current = true
                connect(connection.source, connection.target)
              }}
              onConnectEnd={(event, connection) => {
                if (connected.current || !connection.fromNode) return
                const pointer = 'changedTouches' in event ? event.changedTouches[0] : event
                if (!pointer) return
                const target = document
                  .elementFromPoint(pointer.clientX, pointer.clientY)
                  ?.closest('.react-flow__node')
                  ?.getAttribute('data-id')
                if (target) connect(connection.fromNode.id, target)
              }}
              onMoveStart={(event) => {
                if (event) followFit.current = false
              }}
              minZoom={0.15}
              maxZoom={2}
              connectionRadius={48}
              onInit={(instance) => (flow.current = instance)}
            >
              <FitLayout key={scope?.id ?? 'network'} count={flowNodes.length} follow={followFit} />
              <Background color="#c9d9d4" gap={22} size={1} />
              {/* A touch screen pinches to zoom and fits from the toolbar:
                  controls on the canvas would cover its nodes. */}
              {!touch && (
                <Controls
                  showInteractive={false}
                  fitViewOptions={fitOptions}
                  onZoomIn={() => (followFit.current = false)}
                  onZoomOut={() => (followFit.current = false)}
                  onFitView={() => (followFit.current = true)}
                />
              )}
            </ReactFlow>
          )}
          {network.nodes.length === 0 && (
            <div className="canvas-empty">
              <div className="empty-symbol">
                <Server size={29} />
              </div>
              <h3>No nodes</h3>

              <button className="primary" onClick={addNode} disabled={!editing}>
                <Plus size={16} />
                {editing ? 'Add first node' : 'Switch to Edit to add nodes'}
              </button>
            </div>
          )}
        </div>
        <div className="canvas-footer">
          {path ? (
            <span className="active-path-summary" role="status">
              {(path.paths ?? [path.nodes])
                .map((p) => p.map((id) => network.nodes.find((n) => n.id === id)?.name).join(' → '))
                .join(' | ')}
              {' · '}
              {path.rtt_ms !== undefined && `${path.rtt_ms.toFixed(1)} ms · `}
              {path.state === 'Active'
                ? 'Active path'
                : path.state === 'Unknown'
                  ? 'Unconfirmed'
                  : 'Unavailable'}
            </span>
          ) : (
            <span className="muted">
              {touch ? 'Tap' : 'Ctrl-click'} two nodes to show their active path
            </span>
          )}

          <span>
            <i className="dot online" />
            Connected
          </span>
          <span>
            <i className="dot offline" />
            Down / unknown
          </span>
        </div>
      </section>
      <aside className="inspector" aria-label="Inspector">
        <div className="inspector-title">
          <Settings2 size={17} />
          <h2>
            {path
              ? 'Active path'
              : node
                ? 'Node details'
                : selectedGroupLink
                  ? 'Aggregate link'
                  : edge
                    ? 'Edge details'
                    : scope
                      ? scope.kind === 'group'
                        ? 'Full mesh group'
                        : 'Aggregate link'
                      : 'Network details'}
          </h2>
        </div>
        {!selection && scope && scopeSummary ? (
          <>
            <div className="inspector-intro">
              <h3>
                {scopeGroup?.name ??
                  `${
                    scopeLink?.source_group
                      ? network.groups?.find((g) => g.id === scopeLink.source_group)?.name
                      : network.nodes.find((n) => n.id === scopeLink?.node)?.name
                  } → ${network.groups?.find((g) => g.id === scopeLink?.group)?.name}`}
              </h3>
              <Badge>{scopeSummary.state}</Badge>
            </div>
            <dl className="inspector-summary">
              {scopeGroup && (
                <>
                  <dt>Group ID</dt>
                  <dd>
                    <code style={{ wordBreak: 'break-all', userSelect: 'all' }}>
                      {scopeGroup.id}
                    </code>
                  </dd>
                  <dt>Members</dt>
                  <dd>{scopeGroup.members.length}</dd>
                  <dt>Routing weight</dt>
                  <dd>{scopeGroup.weight ?? 1}</dd>
                </>
              )}
              <dt>Total traffic</dt>
              <dd>{rate(scopeSummary.speed)}</dd>
              <dt>Maximum RTT</dt>
              <dd>
                {scopeSummary.maximum === undefined
                  ? 'Unknown'
                  : `${scopeSummary.maximum.toFixed(1)} ms`}
              </dd>
              <dt>Connected edges</dt>
              <dd>
                {live ? scopeSummary.connected : '—'} / {scopeSummary.total}
              </dd>
            </dl>
            {scopeLink && (
              <fieldset disabled={!editing}>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={scopeLink.enabled}
                    onChange={(e) => updateGroupLink(scopeLink.id, { enabled: e.target.checked })}
                  />
                  Enable link
                </label>
                <Field label="Routing weight">
                  <NumberInput
                    key={`glink:${scopeLink.id}:${editing}`}
                    required
                    min={1}
                    max={4294967295}
                    value={scopeLink.weight}
                    onChange={(weight) => {
                      if (weight !== undefined) updateGroupLink(scopeLink.id, { weight })
                    }}
                    onInvalid={(bad) => markInvalid(`glink:${scopeLink.id}:weight`, bad)}
                  />
                </Field>
                <ConnectionPolicy
                  value={scopeLink}
                  tcpProxy={network.tcp_proxy}
                  change={(patch) => updateGroupLink(scopeLink.id, patch)}
                />
              </fieldset>
            )}
            {editing && (
              <div className="actions">
                {scopeGroup && <button onClick={() => setGroupEditor(scope)}>Edit group</button>}
                <button
                  className="danger"
                  onClick={async () => {
                    if (
                      !(await confirm({
                        title:
                          scope.kind === 'group' ? 'Dissolve group?' : 'Remove aggregate link?',
                        message:
                          scope.kind === 'group'
                            ? 'Dissolve this group and remove its internal edges and aggregate links?'
                            : 'Remove this aggregate link and all its child edges?',
                        confirmLabel: scope.kind === 'group' ? 'Dissolve group' : 'Remove link',
                        danger: true,
                      }))
                    )
                      return
                    change(
                      scope.kind === 'group'
                        ? {
                            ...network,
                            groups: network.groups?.filter((g) => g.id !== scope.id),
                            group_links: network.group_links?.filter(
                              (l) => l.group !== scope.id && l.source_group !== scope.id,
                            ),
                          }
                        : {
                            ...network,
                            group_links: network.group_links?.filter((l) => l.id !== scope.id),
                          },
                    )
                    setScope(null)
                    select(null)
                  }}
                >
                  Remove
                </button>
              </div>
            )}
            <div className="object-list">
              {scopedEdges?.map((e) => (
                <button key={e.id} onClick={() => select({ type: 'edge', id: e.id })}>
                  <Cable size={15} />
                  <span>
                    {network.nodes.find((n) => n.id === e.a)?.name} ↔{' '}
                    {network.nodes.find((n) => n.id === e.b)?.name}
                    <small>
                      {edgeView(network, e, statuses, rates, live).state} ·{' '}
                      {aggregate(network, [e], statuses, rates, live).label}
                    </small>
                  </span>
                </button>
              ))}
            </div>
          </>
        ) : path ? (
          <>
            <div className="inspector-intro">
              <h3>
                {network.nodes.find((n) => n.id === selection?.id)?.name} →{' '}
                {selection?.type === 'path' &&
                  network.nodes.find((n) => n.id === selection.target)?.name}
              </h3>
              <Badge>
                {path.state === 'Active'
                  ? 'Active'
                  : path.state === 'Unknown'
                    ? 'Unknown'
                    : 'Unavailable'}
              </Badge>
            </div>
            <div className="path-latency">
              <span>Total latency</span>
              <strong>{path.rtt_ms === undefined ? '—' : `${path.rtt_ms.toFixed(1)} ms`}</strong>
              <small>Hop RTT sum</small>
            </div>
            {path.reason && <p className="muted">{path.reason}</p>}
            {(path.paths ?? [path.nodes]).map((hops, k) => {
              const between = (a: string, b: string) =>
                allEdges.find((e) => (e.a === a && e.b === b) || (e.a === b && e.b === a))
              return (
                <div key={k}>
                  <p className="muted">
                    {hops.length - 1} hops · Weight{' '}
                    {hops
                      .slice(1)
                      .reduce((sum, id, i) => sum + (between(hops[i], id)?.weight ?? 0), 0)}
                  </p>
                  <ol className="active-path-hops">
                    {hops.map((id, index) => {
                      const hop = index + 1 < hops.length ? between(id, hops[index + 1]) : undefined
                      const view = hop ? edgeView(network, hop, statuses, rates, live) : undefined
                      return (
                        <li key={id}>
                          <strong>{network.nodes.find((n) => n.id === id)?.name}</strong>
                          {view && (
                            <small>
                              {view.state === 'Connected'
                                ? `${view.active!.transport.toUpperCase()} · ${latencyLabel(view.active)}`
                                : view.state}
                            </small>
                          )}
                        </li>
                      )
                    })}
                  </ol>
                </div>
              )
            })}
            <button
              className="wide subtle"
              onClick={() =>
                selection?.type === 'path' &&
                select({ type: 'path', id: selection.target, target: selection.id })
              }
            >
              Reverse direction
            </button>
          </>
        ) : node ? (
          <>
            <div className="inspector-intro">
              <h3>{node.name}</h3>
              <Badge>{nodeState(agent, agentStatus, live)}</Badge>
            </div>
            <fieldset disabled={!editing}>
              <Field label="Node name">
                <input
                  value={node.name}
                  maxLength={128}
                  onChange={(e) =>
                    change({
                      ...network,
                      nodes: network.nodes.map((n) =>
                        n.id === node.id ? { ...n, name: e.target.value } : n,
                      ),
                    })
                  }
                />
              </Field>
              <Field label="Agent">
                <select
                  value={node.agent_id}
                  onChange={(e) =>
                    change({
                      ...network,
                      nodes: network.nodes.map((n) =>
                        n.id === node.id ? { ...n, agent_id: e.target.value } : n,
                      ),
                    })
                  }
                >
                  {state.agents
                    .filter(
                      (a) =>
                        a.id === node.agent_id ||
                        (!a.revoked && !network.nodes.some((n) => n.agent_id === a.id)),
                    )
                    .map((a) => (
                      <option key={a.id} value={a.id}>
                        {a.name}
                      </option>
                    ))}
                </select>
              </Field>
              <Field label="Virtual IP">
                <input
                  value={node.address}
                  onChange={(e) =>
                    change({
                      ...network,
                      nodes: network.nodes.map((n) =>
                        n.id === node.id ? { ...n, address: e.target.value } : n,
                      ),
                    })
                  }
                />
              </Field>
              <label className="check">
                <input
                  type="checkbox"
                  checked={!!node.client}
                  onChange={(e) => {
                    const checked = e.target.checked
                    const nodes = network.nodes.map((n) =>
                      n.id === node.id
                        ? {
                            ...n,
                            client: checked || undefined,
                            advertised_subnets: checked ? undefined : n.advertised_subnets,
                          }
                        : n,
                    )
                    const clientSet = new Set(nodes.filter((n) => n.client).map((n) => n.id))
                    const edges = checked
                      ? network.edges.filter(
                          (edge) => !(clientSet.has(edge.a) && clientSet.has(edge.b)),
                        )
                      : network.edges
                    change(pruneGroups({ ...network, nodes, edges }))
                  }}
                />
                Client node (outbound only)
              </label>
              <div className="advertised-subnets">
                <strong>Advertised subnets</strong>
                {(node.advertised_subnets || []).map((subnet, index) => (
                  <div className="advertised-subnet" key={index}>
                    <Field label="Subnet">
                      <input
                        aria-label={`Advertised subnet ${index + 1}`}
                        placeholder="192.168.10.0/24"
                        value={subnet.prefix}
                        onChange={(e) =>
                          change({
                            ...network,
                            nodes: network.nodes.map((n) =>
                              n.id === node.id
                                ? {
                                    ...n,
                                    advertised_subnets: (n.advertised_subnets || []).map((s, i) =>
                                      i === index ? { ...s, prefix: e.target.value } : s,
                                    ),
                                  }
                                : n,
                            ),
                          })
                        }
                      />
                    </Field>
                    <Field label="Automatic gateway">
                      <select
                        value={subnet.gateway_mode}
                        onChange={(e) =>
                          change({
                            ...network,
                            nodes: network.nodes.map((n) =>
                              n.id === node.id
                                ? {
                                    ...n,
                                    advertised_subnets: (n.advertised_subnets || []).map((s, i) =>
                                      i === index
                                        ? {
                                            ...s,
                                            gateway_mode: e.target
                                              .value as AdvertisedSubnet['gateway_mode'],
                                          }
                                        : s,
                                    ),
                                  }
                                : n,
                            ),
                          })
                        }
                      >
                        <option value="off">Off</option>
                        <option value="route">Routing</option>
                        <option value="snat">SNAT (Linux)</option>
                      </select>
                    </Field>
                    <Field label="Metric">
                      <NumberInput
                        key={`${node.id}:${index}:${editing}`}
                        ariaLabel={`Advertised subnet ${index + 1} metric`}
                        min={0}
                        max={4294967295}
                        value={subnet.metric}
                        onChange={(metric) =>
                          change({
                            ...network,
                            nodes: network.nodes.map((n) =>
                              n.id === node.id
                                ? {
                                    ...n,
                                    advertised_subnets: (n.advertised_subnets || []).map((s, i) =>
                                      i === index ? { ...s, metric } : s,
                                    ),
                                  }
                                : n,
                            ),
                          })
                        }
                        onInvalid={(bad) => markInvalid(`metric:${node.id}:${index}`, bad)}
                      />
                    </Field>
                    {editing && (
                      <button
                        type="button"
                        className="subtle"
                        onClick={() =>
                          change({
                            ...network,
                            nodes: network.nodes.map((n) =>
                              n.id === node.id
                                ? {
                                    ...n,
                                    advertised_subnets: (n.advertised_subnets || []).filter(
                                      (_, i) => i !== index,
                                    ),
                                  }
                                : n,
                            ),
                          })
                        }
                      >
                        Remove subnet
                      </button>
                    )}
                  </div>
                ))}
                {editing && (
                  <button
                    type="button"
                    className="subtle wide"
                    disabled={(node.advertised_subnets || []).length >= 64}
                    onClick={() =>
                      change({
                        ...network,
                        nodes: network.nodes.map((n) =>
                          n.id === node.id
                            ? {
                                ...n,
                                advertised_subnets: [
                                  ...(n.advertised_subnets || []),
                                  { prefix: '', gateway_mode: 'off' },
                                ],
                              }
                            : n,
                        ),
                      })
                    }
                  >
                    Add subnet
                  </button>
                )}
              </div>
            </fieldset>
            <dl>
              <dt>Public IP</dt>
              <dd>
                {nodeGeography?.public_ips.length
                  ? nodeGeography.public_ips.map((ip) => (
                      <div className="mono" key={ip}>
                        {ip}
                      </div>
                    ))
                  : geography.error
                    ? 'Unavailable'
                    : !geography.data
                      ? 'Loading…'
                      : 'Not reported'}
              </dd>
              <dt>GeoIP location</dt>
              <dd>
                {nodeGeography?.location
                  ? [nodeGeography.location.city, nodeGeography.location.country]
                      .filter(Boolean)
                      .join(', ') || 'Unknown city'
                  : geography.error ||
                    (geography.data?.pending
                      ? 'Locating agents…'
                      : geography.data?.error || nodeGeography?.reason || 'Not located')}
              </dd>
              {nodeGeography?.location && (
                <>
                  <dt>Coordinates</dt>
                  <dd className="mono">
                    {nodeGeography.location.latitude.toFixed(4)},{' '}
                    {nodeGeography.location.longitude.toFixed(4)}
                  </dd>
                  <dt>GeoIP address</dt>
                  <dd className="mono">{nodeGeography.location.ip}</dd>
                  <dt>GeoIP source</dt>
                  <dd>
                    {geography.data?.database === 'IP.SB' ? (
                      <a href="https://ip.sb/api/" target="_blank" rel="noreferrer">
                        IP Geolocation by IP.SB
                      </a>
                    ) : (
                      geography.data?.database
                    )}
                  </dd>
                </>
              )}
              <dt>Agent version</dt>
              <dd>{agentStatus?.version || 'Not reported'}</dd>
              <dt>Applied revision</dt>
              <dd>{agentStatus?.applied_revision ?? '—'}</dd>
              <dt>Last seen</dt>
              <dd>
                {agentStatus?.last_seen && !agentStatus.last_seen.startsWith('0001')
                  ? new Date(agentStatus.last_seen).toLocaleString()
                  : 'Never'}
              </dd>
              <dt>Node ID</dt>
              <dd className="mono">{shortID(node.id)}</dd>
            </dl>
            <ResourceDetails status={agentStatus} live={live} />
            {agentStatus?.config_error && (
              <p role="alert" className="error">
                {agentStatus.config_error}
              </p>
            )}
            {agentStatus?.runtime_error && (
              <p role="alert" className="error">
                {agentStatus.runtime_error}
              </p>
            )}
            <FailureCounters counters={agentStatus?.counters} />
            <EventTimeline
              events={(agentStatus?.events ?? [])
                .filter((e) => !e.network_id || e.network_id === network.id)
                .map((e) => ({ ...e, agent: node.agent_id }))}
              network={network}
              edges={allEdges}
            />
            <h4>Advertised endpoints</h4>
            {agent?.endpoints?.length ? (
              agent.endpoints.map((ep) => (
                <div className="endpoint" key={ep.id}>
                  <span className="tag">{ep.source}</span>
                  <code>{ep.url}</code>
                </div>
              ))
            ) : (
              <p className="muted">No endpoints reported yet.</p>
            )}
            {editing && (
              <button
                className="danger wide"
                onClick={() => {
                  change(removeNode(network, node.id))
                  select(null)
                }}
              >
                Remove node and its edges
              </button>
            )}
          </>
        ) : selectedGroupLink && selectedGroupLinkSummary ? (
          <>
            <div className="inspector-intro">
              <h3>
                {selectedGroupLink.source_group
                  ? network.groups?.find((g) => g.id === selectedGroupLink.source_group)?.name
                  : network.nodes.find((n) => n.id === selectedGroupLink.node)?.name}
                <span className="muted"> → </span>
                {network.groups?.find((g) => g.id === selectedGroupLink.group)?.name}
              </h3>
              <Badge>{selectedGroupLinkSummary.state}</Badge>
            </div>
            <dl className="inspector-summary">
              <dt>Total traffic</dt>
              <dd>{rate(selectedGroupLinkSummary.speed)}</dd>
              <dt>Maximum RTT</dt>
              <dd>
                {selectedGroupLinkSummary.maximum === undefined
                  ? 'Unknown'
                  : `${selectedGroupLinkSummary.maximum.toFixed(1)} ms`}
              </dd>
              <dt>Connected edges</dt>
              <dd>
                {live ? selectedGroupLinkSummary.connected : '—'} / {selectedGroupLinkSummary.total}
              </dd>
            </dl>
            <fieldset disabled={!editing}>
              <label className="check">
                <input
                  type="checkbox"
                  checked={selectedGroupLink.enabled}
                  onChange={(e) =>
                    updateGroupLink(selectedGroupLink.id, { enabled: e.target.checked })
                  }
                />
                Enable link
              </label>
              <Field label="Routing weight">
                <NumberInput
                  key={`glink:${selectedGroupLink.id}:${editing}`}
                  required
                  min={1}
                  max={4294967295}
                  value={selectedGroupLink.weight}
                  onChange={(weight) => {
                    if (weight !== undefined) updateGroupLink(selectedGroupLink.id, { weight })
                  }}
                  onInvalid={(bad) => markInvalid(`glink:${selectedGroupLink.id}:weight`, bad)}
                />
              </Field>
              <ConnectionPolicy
                value={selectedGroupLink}
                tcpProxy={network.tcp_proxy}
                change={(patch) => updateGroupLink(selectedGroupLink.id, patch)}
              />
            </fieldset>
            {editing && (
              <button
                className="danger wide"
                onClick={async () => {
                  if (
                    !(await confirm({
                      title: 'Remove aggregate link?',
                      message: 'Remove this aggregate link and all its child edges?',
                      confirmLabel: 'Remove link',
                      danger: true,
                    }))
                  )
                    return
                  change({
                    ...network,
                    group_links: network.group_links?.filter((l) => l.id !== selectedGroupLink.id),
                  })
                  select(null)
                }}
              >
                Remove link
              </button>
            )}
            {!!selectedGroupLinkEdges?.length && (
              <>
                <h4>
                  Child edges <span className="count">{selectedGroupLinkEdges.length}</span>
                </h4>
                <div className="object-list">
                  {selectedGroupLinkEdges.map((e) => (
                    <button key={e.id} onClick={() => select({ type: 'edge', id: e.id })}>
                      <Cable size={15} />
                      <span>
                        {network.nodes.find((n) => n.id === e.a)?.name} ↔{' '}
                        {network.nodes.find((n) => n.id === e.b)?.name}
                        <small>
                          {edgeView(network, e, statuses, rates, live).state} ·{' '}
                          {aggregate(network, [e], statuses, rates, live).label}
                        </small>
                      </span>
                    </button>
                  ))}
                </div>
              </>
            )}
          </>
        ) : edge ? (
          <>
            <div className="inspector-intro">
              <h3>
                {network.nodes.find((n) => n.id === edge.a)?.name}
                <span className="muted"> ↔ </span>
                {network.nodes.find((n) => n.id === edge.b)?.name}
              </h3>
              <Badge>{edgeView(network, edge, statuses, rates, live).state}</Badge>
            </div>
            {derivedOwner && (
              <button
                onClick={() => {
                  if ('members' in derivedOwner) {
                    enter('group', derivedOwner.id)
                    if (editing) setGroupEditor({ kind: 'group', id: derivedOwner.id })
                  } else {
                    setScope(null)
                    select({ type: 'edge', id: derivedOwner.id })
                  }
                }}
              >
                Shared {'members' in derivedOwner ? 'group' : 'link'} settings
              </button>
            )}
            {derivedOwner && (
              <p className="mesh-note">
                {overridden
                  ? 'This edge overrides the shared settings.'
                  : 'This edge inherits the shared settings; changes here apply only to it.'}
              </p>
            )}
            {editing && derivedOwner && sharedEdge && overridden && (
              <button
                onClick={() =>
                  updateOwner(derivedOwner, setOverride(derivedOwner, sharedEdge, sharedEdge))
                }
              >
                Reset to shared settings
              </button>
            )}
            <fieldset disabled={!editing}>
              <label className="check">
                <input
                  type="checkbox"
                  checked={edge.enabled}
                  onChange={(e) => updateEdge({ enabled: e.target.checked })}
                />
                Enable edge
              </label>
              <Field label="Routing weight">
                <NumberInput
                  key={`${edge.id}:${editing}`}
                  required
                  min={1}
                  max={4294967295}
                  value={edge.weight}
                  onChange={(weight) => {
                    if (weight !== undefined) updateEdge({ weight })
                  }}
                  onInvalid={(bad) => markInvalid(`edge:${edge.id}:weight`, bad)}
                />
              </Field>
              <>
                <h4>Allowed transports</h4>
                <div className="checks">
                  {transports.map((t) => (
                    <label className="check" key={t}>
                      <input
                        type="checkbox"
                        checked={edge.transports.includes(t)}
                        disabled={network.tcp_proxy && t === 'udp' && !edge.transports.includes(t)}
                        title={
                          network.tcp_proxy && t === 'udp'
                            ? 'The TCP proxy allows only reliable transports'
                            : undefined
                        }
                        onChange={(e) =>
                          updateEdge({
                            transports: e.target.checked
                              ? [...edge.transports, t]
                              : edge.transports.filter((v) => v !== t),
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
                      checked={!!edge.methods[key]}
                      disabled={key === 'hole_punch_extension' && !edge.methods.hole_punch}
                      onChange={(e) =>
                        updateEdge({
                          methods: {
                            ...edge.methods,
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
                <Field label="Preferred path">
                  <select
                    value={edge.preferred_candidate ?? ''}
                    onChange={(e) => updateEdge({ preferred_candidate: e.target.value })}
                  >
                    <option value="">Automatic · Lowest RTT</option>
                    {[...new Map(connections.map((c) => [c.candidate, c])).values()].map((c) => (
                      <option key={c.candidate} value={c.candidate}>
                        {c.transport.toUpperCase()} · {c.ends[0].address ?? 'Unknown'} ↔{' '}
                        {c.ends[1].address ?? 'Unknown'}
                      </option>
                    ))}
                    {edge.preferred_candidate &&
                      !edgeView(network, edge, statuses, rates, live).links.some(
                        (l) => l.candidate_id === edge.preferred_candidate,
                      ) && (
                        <option value={edge.preferred_candidate}>
                          Saved path · {shortID(edge.preferred_candidate)}
                        </option>
                      )}
                  </select>
                </Field>
              </>
            </fieldset>
            <h4>Connections · {connections.length}</h4>
            {connections.map((c) => (
              <div className="link-detail" key={c.id}>
                <div>
                  <strong title={c.id}>Link {shortID(c.id)}</strong>
                  <Badge>{!live ? 'Unknown' : c.state}</Badge>
                </div>
                {c.ends.map((end, index) => {
                  const address = endpointParts(end.address)
                  return (
                    <div className="connection-end" key={index}>
                      <div className="connection-end-heading">
                        <strong>{end.name}</strong>
                        <span className="tag">
                          {(end.report?.transport ?? c.transport).toUpperCase()}
                        </span>
                      </div>
                      <div className="connection-address">
                        <code>{address.ip}</code>
                        <span>Port {address.port}</span>
                      </div>
                      {end.report ? (
                        <>
                          <div className="link-metrics">
                            <span>{latencyLabel(end.report)} RTT</span>
                            <span>{probeLabel(end.report)}</span>
                            <span>↓ {bytes(end.report.rx_bytes)}</span>
                            <span>↑ {bytes(end.report.tx_bytes)}</span>
                          </div>
                          {live && <LinkHealth report={end.report} />}
                        </>
                      ) : (
                        <small>Awaiting report</small>
                      )}
                    </div>
                  )
                })}
              </div>
            ))}
            {!connections.length && <p className="muted">No links reported.</p>}
            {editing && !derivedOwner && (
              <button
                className="danger wide"
                onClick={() => {
                  change({
                    ...network,
                    edges: network.edges.filter((e) => e.id !== edge.id),
                  })
                  select(null)
                }}
              >
                Remove edge
              </button>
            )}
          </>
        ) : (
          <>
            <div className="inspector-intro">
              <h3>{network.name}</h3>
            </div>
            <dl className="inspector-summary">
              <dt>Network ID</dt>
              <dd>
                <code style={{ wordBreak: 'break-all', userSelect: 'all' }}>{network.id}</code>
              </dd>
            </dl>
            <AdvertisedSubnets network={network} open={(id) => select({ type: 'node', id })} />
            <fieldset disabled={!editing}>
              <Field label="Network name">
                <input
                  value={network.name}
                  maxLength={128}
                  onChange={(e) => change({ ...network, name: e.target.value })}
                />
              </Field>
              <Field label="Subnet (CIDR)">
                <input
                  value={network.cidr}
                  onChange={(e) => change({ ...network, cidr: e.target.value })}
                />
              </Field>
              <Field label="TUN MTU">
                <NumberInput
                  key={`${network.id}:mtu:${editing}`}
                  required
                  min={1280}
                  max={9000}
                  value={network.mtu}
                  onChange={(mtu) => {
                    if (mtu !== undefined) change({ ...network, mtu })
                  }}
                  onInvalid={(bad) => markInvalid('network:mtu', bad)}
                />
              </Field>
              <Field label="Key derivation">
                <select
                  value={network.key_exchange || 'x25519'}
                  onChange={(e) => change({ ...network, key_exchange: e.target.value })}
                >
                  <option value="x25519">X25519</option>
                  <option value="x25519-mlkem768">X25519 + ML-KEM-768</option>
                  <option value="x25519-mlkem1024">X25519 + ML-KEM-1024</option>
                  <option value="mlkem768">ML-KEM-768</option>
                  <option value="mlkem1024">ML-KEM-1024</option>
                </select>
              </Field>
              <Field label="Session encryption">
                <select
                  value={network.cipher}
                  onChange={(e) => change({ ...network, cipher: e.target.value })}
                >
                  <option value="aes-128-gcm">AES-128-GCM</option>
                  <option value="aes-256-gcm">AES-256-GCM</option>
                  <option value="chacha20-poly1305">ChaCha20-Poly1305</option>
                </select>
              </Field>
              <Field label="Equal-cost paths">
                <select
                  value={network.equal_cost_paths ?? 'lowest-id'}
                  onChange={(e) =>
                    change({
                      ...network,
                      equal_cost_paths: e.target.value === 'ecmp' ? 'ecmp' : undefined,
                    })
                  }
                >
                  <option value="lowest-id">Lowest node ID</option>
                  <option value="ecmp">ECMP (hash per flow)</option>
                </select>
              </Field>
              <Field label="Failover time (ms)">
                <NumberInput
                  key={`${network.id}:failover:${editing}`}
                  min={1000}
                  max={120000}
                  placeholder="6000"
                  value={network.failover_time_ms}
                  onChange={(failover_time_ms) => change({ ...network, failover_time_ms })}
                  onInvalid={(bad) => markInvalid('network:failover', bad)}
                />
              </Field>
              <TCPProxyField network={network} change={change} />
            </fieldset>
            <EventTimeline
              events={network.nodes.flatMap((n) =>
                (status.get(n.agent_id)?.events ?? [])
                  .filter((e) => e.network_id === network.id)
                  .map((e) => ({ ...e, agent: n.agent_id })),
              )}
              network={network}
              edges={allEdges}
            />
          </>
        )}
        {selection && (
          <button className="wide subtle" onClick={() => select(null)}>
            {scope ? 'Back to overview' : 'Back to network details'}
          </button>
        )}
      </aside>
    </div>
  )
}

const gatewayLabels: Record<AdvertisedSubnet['gateway_mode'], string> = {
  off: 'Off',
  route: 'Routing',
  snat: 'SNAT',
}

// AdvertisedSubnets shows which nodes advertise which subnets, with the
// gateway each runs for it and its metric; a node's name opens its details.
function AdvertisedSubnets({ network, open }: { network: Network; open: (id: string) => void }) {
  const rows = advertisedSubnets(network)
  return (
    <section className="advertised-overview" aria-label="Advertised subnets">
      <h4>
        Advertised subnets <span className="count">{rows.length}</span>
      </h4>
      {rows.length === 0 ? (
        <p className="muted">No node advertises a subnet.</p>
      ) : (
        <table className="subnet-table">
          <thead>
            <tr>
              <th>Subnet</th>
              <th>Node</th>
              <th>Gateway</th>
              <th>Metric</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((row, i) => (
              <tr key={`${row.node.id}:${row.prefix}:${i}`}>
                <td>
                  <code>{row.prefix}</code>
                </td>
                <td>
                  <button type="button" className="link" onClick={() => open(row.node.id)}>
                    {row.node.name}
                  </button>
                </td>
                <td>{gatewayLabels[row.gateway_mode] ?? row.gateway_mode}</td>
                <td>{row.metric}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}

// TCPProxyField turns the TCP proxy on or off. It stays off while an Edge
// allows UDP, and names those Edges.
function TCPProxyField({ network, change }: { network: Network; change: (n: Network) => void }) {
  const blocking = network.tcp_proxy ? [] : unreliableEdges(network)
  const name = (id: string) => network.nodes.find((n) => n.id === id)?.name ?? shortID(id)
  return (
    <>
      <label className="check">
        <input
          type="checkbox"
          checked={!!network.tcp_proxy}
          disabled={blocking.length > 0}
          onChange={(e) => change({ ...network, tcp_proxy: e.target.checked || undefined })}
        />
        TCP proxy: carry TCP as streams from entry to exit
      </label>
      {blocking.length > 0 && (
        <small>
          Needs every Edge to allow only TCP, WS or WSS. These allow UDP:{' '}
          {blocking.map((e) => `${name(e.a)}–${name(e.b)} (${e.transports.join(', ')})`).join('; ')}
        </small>
      )}
    </>
  )
}

const failureLabels: Record<string, string> = {
  handshake_failed_unknown_peer: 'Unknown peer',
  handshake_failed_kex_mismatch: 'Key exchange mismatch',
  handshake_failed_suite_mismatch: 'Cipher mismatch',
  handshake_failed_hello_rejected: 'HELLO refused',
  handshake_failed_replay: 'Replayed handshake',
  handshake_failed_timeout: 'Handshake timed out',
  handshake_failed_refused: 'Handshake refused by peer',
  handshake_failed_undecryptable: 'Undecryptable data',
  mtu_dropped: 'Packets over the MTU',
}

// FailureCounters lists the Agent's handshake failures by reason and its
// packets dropped for the MTU, when any.
function FailureCounters({ counters }: { counters?: Record<string, number> }) {
  const shown = Object.entries(failureLabels).filter(([key]) => (counters?.[key] ?? 0) > 0)
  if (!shown.length) return null
  return (
    <>
      <h4>Failures</h4>
      <dl className="inspector-summary">
        {shown.map(([key, label]) => (
          <Fragment key={key}>
            <dt>{label}</dt>
            <dd>{counters![key]}</dd>
          </Fragment>
        ))}
      </dl>
    </>
  )
}

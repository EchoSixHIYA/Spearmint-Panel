import { uiText } from './i18n'
import { useId, useLayoutEffect, useMemo, useRef, useState, type CSSProperties } from 'react'
import { createPortal } from 'react-dom'
import { graftGroups, type NodeView } from './console-data'
import { Icon, nodeConnectionLabel, shortId } from './ui'
import { NetworkCanvas } from './network-canvas'
import { useNetworkMemory, type RememberedEdge } from './network-memory'
import { NodeResourceStats, useNodeResources, type NodeResourceSample } from './node-resources'
import './network-map.css'
import { graphLayers, linkGeometry } from './network-geometry'
import { flowMarks, graftPaint, phases, wireFlow } from './network-flow'
import { ringLayout, ringWires } from './network-rings'
import { nodeIcon, nodeTypes } from './node-types'

type Link = { id: string; from: string; to: string; kind: 'active' | 'selected' | 'alternative'; shared?: boolean; pending?: boolean }
export type NodeMenuAnchor = { x: number; y: number; trigger: HTMLElement }
export type NodeMenuHandler = (node: NodeView, anchor: NodeMenuAnchor) => void

function reportedLinks(nodes: NodeView[], current: NodeView, paths: Map<string, string[]>, rememberedDepths: Map<string, number>, rememberedEdges: RememberedEdge[], target?: string, alternative?: readonly string[]) {
  const positions = new Map<string, number>()
  const relayPositions = new Map<string, number>()
  const links = new Map<string, Link>()
  for (const { from, to } of rememberedEdges) {
    const id = [from, to].sort().join('/')
    links.set(id, { id, from, to, kind: 'active', pending: true })
  }
  for (const node of nodes) {
    const path = node.activePath ?? paths.get(node.id)
    if (!path) continue
    positions.set(node.id, path.length - 1)
    for (let depth = 1; depth < path.length; depth++) {
      const from = path[depth - 1], to = path[depth]
      if (depth < path.length - 1) relayPositions.set(to, Math.min(depth, relayPositions.get(to) ?? depth))
      const id = [from, to].sort().join('/')
      const previous = links.get(id)
      if (!previous || (previous.pending && node.activePath) || (node.id === target && (node.activePath || previous.pending))) {
        links.set(id, { id, from, to, kind: node.id === target ? 'selected' : 'active', pending: !node.activePath })
      }
    }
  }
  const depths = new Map([...relayPositions, ...positions, [current.id, 0]])
  for (const node of nodes) if (!depths.has(node.id)) depths.set(node.id, rememberedDepths.get(node.id) ?? 1)
  const alternativeOnly = new Set<string>()
  if (alternative) for (let depth = 1; depth < alternative.length; depth++) {
    const from = alternative[depth - 1], to = alternative[depth]
    if (!depths.has(to)) {
      depths.set(to, depth)
      alternativeOnly.add(to)
    }
    const id = [from, to].sort().join('/')
    const previous = links.get(id)
    links.set(id, previous ? { ...previous, shared: true }
      : { id, from, to, kind: 'alternative' })
  }
  return { depths: graphLayers(current.id, depths.keys(), [...links.values()], rememberedDepths), alternativeOnly, links: [...links.values()] }
}

function graftColor(node?: NodeView) {
  const hue = node?.peer?.graft?.hue
  return hue == null ? undefined : { '--graft-hue': hue } as CSSProperties
}

export function GraftLegend({ nodes }: { nodes: NodeView[] }) {
  const groups = graftGroups(nodes.map(n => n.peer))
  if (!groups.length) return null
  return <a className="graft-legend" href="#/federation"><span>{uiText("本 Grove")}</span>
    {groups.map(({ realm, name, depth, hue, count }) =>
      <span key={realm} style={{ '--graft-hue': hue } as CSSProperties} title={name + ' · ' + depth + " " + uiText("层嫁接")}>{name} · {count} {uiText("台")}</span>
    )} {uiText("管理嫁接 ↗")}
  </a>
}

const legendLine = [{ x: 0, y: 6 }, { x: 40, y: 6 }]

export function FlowLegend() {
  return <span className="mesh-flow-legend" title={uiText("箭纹指向接收端，折纹表示双方都成功发起过连接。")}>
    <span><svg aria-hidden="true" viewBox="5 0 30 12"><path d={flowMarks(legendLine, 'forward').join('')} /></svg>{uiText("建连方向")}</span>
    <span><svg aria-hidden="true" viewBox="5 0 30 12"><path d={flowMarks(legendLine, 'both').join('')} /></svg>{uiText("双向建连")}</span>
  </span>
}

function Wire({ from, to, path, points, pending, kind, shared }: {
  from?: NodeView; to?: NodeView; path: string; points: { x: number; y: number }[]; pending?: boolean; kind: Link['kind']; shared?: boolean
}) {
  const paintId = useId()
  const paint = graftPaint(from, to, points)
  const first = points[0], last = points.at(-1)!
  const flow = pending || kind === 'alternative' ? undefined : wireFlow(from, to)
  const stroke = paint?.gradient ? 'url(#' + paintId + ')' : paint?.start
  const wireClass = paint ? 'mesh-wire mesh-graft-wire' : 'mesh-wire'
  const marks = useMemo(() => flow ? flowMarks(points, flow) : [], [points, flow])
  return <>
    <path d={path} className="mesh-wire-halo" />
    {paint?.gradient && <defs>
      <linearGradient id={paintId} gradientUnits="userSpaceOnUse" {...paint.gradient}>
        <stop offset="0" stopColor={paint.start} />
        <stop offset="1" stopColor={paint.end} />
      </linearGradient>
    </defs>}
    {marks.length ? <g className="mesh-flow" data-flow={flow}>
      {marks.map((d, phase) => <path key={phase} className={wireClass} d={d}
        style={{ stroke, '--mesh-phase': phase / phases - 1 } as CSSProperties} />)}
    </g> : <path d={path} className={wireClass} style={{ stroke }} />}
    {shared && !paint && <path d={path} className="mesh-wire-shared" />}
    <circle cx={first.x} cy={first.y} r="3.5" style={{ fill: paint?.start }} />
    <circle cx={last.x} cy={last.y} r="3.5" style={{ fill: paint?.end }} />
  </>
}

function Connections({ links, byId, radial = false }: { links: Link[]; byId: Map<string, NodeView>; radial?: boolean }) {
  const overlay = useRef<SVGSVGElement>(null)
  const [lines, setLines] = useState<Array<NonNullable<ReturnType<typeof linkGeometry>> & Pick<Link, 'id' | 'kind' | 'shared' | 'from' | 'to' | 'pending'>>>([])
  useLayoutEffect(() => {
    const graph = overlay.current?.parentElement
    if (!graph) return
    const cards = new Map(Array.from(graph.querySelectorAll<HTMLElement>('[data-mesh-node]'), (card) => [card.dataset.meshNode, card]))
    function draw() {
      if (!graph) return
      const visibleBounds = graph.getBoundingClientRect()
      const scaleX = visibleBounds.width / graph.offsetWidth || 1
      const scaleY = visibleBounds.height / graph.offsetHeight || 1
      const bounds = new DOMRect(0, 0, graph.offsetWidth, graph.offsetHeight)
      const vertical = getComputedStyle(graph).gridAutoFlow === 'row'
      const rects = new Map(Array.from(cards, ([id, card]) => {
        const rect = card.getBoundingClientRect()
        return [id, new DOMRect((rect.left - visibleBounds.left) / scaleX, (rect.top - visibleBounds.top) / scaleY,
          rect.width / scaleX, rect.height / scaleY)]
      }))
      setLines(links.filter(({ from, to }) => rects.has(from) && rects.has(to)).flatMap(({ id, from, to, kind, shared, pending }, lane) => {
        const geometry = linkGeometry(rects.get(from)!, rects.get(to)!, bounds, vertical, radial,
          [...rects].filter(([node]) => node !== from && node !== to).map(([, rect]) => rect), lane)
        return geometry ? [{ id, kind, shared, pending, from, to, ...geometry }] : []
      }))
    }
    draw()
    const observer = new ResizeObserver(draw)
    observer.observe(graph)
    cards.forEach((card) => observer.observe(card))
    return () => observer.disconnect()
  }, [links, radial])
  return <svg ref={overlay} className="mesh-connections" aria-hidden="true">
    {lines.map(({ id, path, points, kind, shared, from, to, pending }) => <g key={id} className={`mesh-link-${kind}${pending ? ' mesh-link-pending' : ''}`} data-from={from} data-to={to}>
      <Wire from={byId.get(from)} to={byId.get(to)} path={path} points={points} kind={kind} pending={pending} shared={shared} />
    </g>)}
  </svg>
}

function NetworkPreview({ current, levels, byId, links, paths }: {
  current: NodeView; levels: Map<number, string[]>; byId: Map<string, NodeView>; links: Link[]; paths: Map<string, string[]>
}) {
  const angles = new Map<string, number>()
  const positions = [{ id: current.id, x: 0, y: 0 }]
  const startAngle = -5 * Math.PI / 6
  const turn = 2 * Math.PI
  // Geometric rings group nearby nodes without implying a hop count; exact hops remain in the detailed map.
  // A 120px separation clears every complete 80 × 70 node-and-label box, including between rings.
  const spacing = 120
  const remaining = [...levels].filter(([depth]) => depth > 0).flatMap(([, members]) => [...members].sort())
  let radius = 0
  while (remaining.length) {
    radius += spacing
    const capacity = Math.floor(Math.PI / Math.asin(spacing / (2 * radius)) + 1e-9)
    const members = remaining.splice(0, capacity)
    const ringSize = members.length
    const slotCount = angles.size === 0 ? ringSize
      : Math.max(ringSize, Math.floor(Math.PI / Math.asin(spacing / (2 * radius))))
    const slots = Array.from({ length: slotCount }, (_, index) => startAngle + index * turn / slotCount)
    for (const [index, id] of members.entries()) {
      const parent = paths.get(id)?.at(-2) ?? links.find((link) => link.to === id && angles.has(link.from))?.from
      const preferred = angles.get(parent ?? '') ?? startAngle + index * turn / ringSize
      const best = slots.reduce((closest, angle, i) =>
        Math.cos(angle - preferred) > Math.cos(slots[closest] - preferred) ? i : closest, 0)
      const [angle] = slots.splice(best, 1)
      angles.set(id, angle)
      positions.push({ id, x: Math.cos(angle) * radius, y: Math.sin(angle) * radius })
    }
  }
  const extent = positions.reduce((bounds, { x, y }) => ({ left: Math.min(bounds.left, x), right: Math.max(bounds.right, x),
    top: Math.min(bounds.top, y), bottom: Math.max(bounds.bottom, y) }), { left: 0, right: 0, top: 0, bottom: 0 })
  const width = extent.right - extent.left + 128, height = extent.bottom - extent.top + 118

  return <div className="mesh-preview" role="group" aria-label={uiText("已报告的网络拓扑，{0} 个节点，{1} 条链路", positions.length, links.length)}
    style={{ width, height }}>
    <Connections byId={byId} links={links} radial />
    {positions.map(({ id, x, y }) => {
      const node = byId.get(id)
      const name = node?.name ?? shortId(id)
      const status = node ? nodeConnectionLabel(node) : uiText("路径中继")
      const latency = node?.status === 'online' ? node.peer?.rtt_ms : null
      const label = [name, node?.local && uiText("当前节点"), status, latency != null && `${latency.toFixed(1)} ms`].filter(Boolean).join(' · ')
      const marker = <>
        <span className="mesh-preview-marker" data-mesh-node={id}>
          <Icon name={node ? nodeIcon(node) : 'route'} size={18} />
        </span>
        <span className="mesh-preview-name">{name}</span>
      </>
      const props = {
        className: `mesh-preview-node${node?.peer?.graft ? ' is-graft' : ''}${node?.local ? ' is-local' : ''}${node?.status === 'online' ? ' is-online' : ''}`,
        style: { ...graftColor(node), left: x - extent.left + 64, top: y - extent.top + 59 },
        title: label,
      }
      return node ? <a key={id} {...props} href={`#/nodes/${id}`} aria-label={label}>{marker}</a>
        : <div key={id} {...props}>{marker}</div>
    })}
  </div>
}

function MapNode({ node, sample, marker = false, plotted = false, selected = false, selectTarget = false, onPick, onNodeMenu }: {
  marker?: boolean
  node: NodeView; sample?: NodeResourceSample; plotted?: boolean; selected?: boolean; selectTarget?: boolean
  onPick?: (id: string) => void
  onNodeMenu?: NodeMenuHandler
}) {
  const online = node.status === 'online'
  const latency = online ? node.peer?.rtt_ms : null
  const kind = online && !node.peer?.graft && node.peer?.route_diagnostics?.connection_kind
  const linkLabel = kind === 'lan' ? uiText("局域网") : kind === 'relay' ? uiText("中继")
    : kind === 'public' ? uiText("公网直连") : kind === 'direct' ? uiText("直连") : ""
  const props = { style: graftColor(node), className: `mesh-node${node.peer?.graft ? ' is-graft' : ''}${node.local ? ' is-local' : ''}${online ? ' is-online' : ''}${selected ? ' is-target' : ''}`,
    'data-mesh-node': plotted ? node.id : undefined, title: node.peer?.graft ? node.peer.graft.name + ' · ' + node.name : marker ? undefined : node.name,
    'aria-label': marker ? [node.name, node.local && uiText("当前节点"), nodeConnectionLabel(node), linkLabel, latency != null && `${latency.toFixed(1)} ms`].filter(Boolean).join(' · ') : undefined }
  const card = marker ? <>
    <span className="mesh-node-icon"><Icon name={nodeIcon(node)} size={19} /></span>
    <span className="mesh-node-info"><strong>{node.name}</strong>
      <small><span className="mesh-status-dot" />{node.local ? uiText("当前节点")
        : [linkLabel, latency != null ? `${latency.toFixed(1)} ms` : nodeConnectionLabel(node)].filter(Boolean).join(" · ")}</small>
    </span>
  </> : <>
    <span className="mesh-node-header">
    <span className="mesh-node-icon" title={nodeTypes[node.nodeType ?? 'generic'].label}><Icon name={nodeIcon(node)} size={21} /></span>
    <span className="mesh-node-info"><strong>{node.name}</strong></span>
    <span className="mesh-node-connection"><small><span className="mesh-status-dot" />{nodeConnectionLabel(node)}</small>
      <small className="mesh-latency" title={uiText("心跳往返时间")}>{latency != null ? `${latency.toFixed(1)} ms` : node.local ? uiText("本机") : '—'}</small></span>
    </span>
    <NodeResourceStats sample={sample} online={online} />
  </>
  const item = onPick ? <button {...props} type="button" aria-pressed={selected}
    disabled={node.local ? !online : !node.peer?.enabled || ['disabled', 'quarantined'].includes(node.status)}
    onClick={() => onPick(node.id)}>{card}</button>
    : <a {...props} href={`#/${selectTarget && !node.local ? 'topology' : 'nodes'}/${node.id}`}
    aria-current={selectTarget && selected ? 'location' : undefined}>{card}</a>
  if (!onNodeMenu) return item
  return <div className="mesh-node-shell" onContextMenu={event => {
    event.preventDefault(); event.stopPropagation()
    onNodeMenu(node, { x: event.clientX, y: event.clientY, trigger: event.currentTarget.querySelector<HTMLElement>('a,button')! })
  }} onKeyDown={event => {
    if (event.key !== 'ContextMenu' && !(event.shiftKey && event.key === 'F10')) return
    event.preventDefault(); event.stopPropagation()
    const rect = event.currentTarget.getBoundingClientRect()
    onNodeMenu(node, { x: rect.left + 20, y: rect.top + 30, trigger: event.target as HTMLElement })
  }}>{item}<button className="mesh-node-menu-button" type="button" data-mesh-menu
    aria-label={uiText("{0}的操作菜单", node.name)} aria-haspopup="menu" title={uiText("节点操作")}
    onPointerDown={event => event.stopPropagation()} onClick={event => {
      event.stopPropagation()
      const rect = event.currentTarget.getBoundingClientRect()
      onNodeMenu(node, { x: rect.right, y: rect.bottom, trigger: event.currentTarget })
    }}><Icon name="more" size={16} /></button></div>
}

function MapRelay({ id, alternative }: { id: string; alternative: boolean }) {
  return <div className="mesh-node mesh-relay" data-mesh-node={id} title={`${id} · ${alternative ? uiText("备路经过") : uiText("中继经过")}`}>
    <span className="mesh-node-header"><span className="mesh-node-icon"><Icon name="route" size={21} /></span>
      <span className="mesh-node-info"><strong>{shortId(id)}</strong></span><span className="mesh-node-connection"><small>{uiText("状态未知")}</small><small>—</small></span></span>
    <NodeResourceStats online={false} />
  </div>
}

function NodeRings({ current, depths, links, byId, resources, target, onNodeMenu, statsSlot }: {
  statsSlot?: HTMLElement | null
  current: string; depths: Map<string, number>; links: Link[]; byId: Map<string, NodeView>
  resources: ReadonlyMap<string, NodeResourceSample>; target?: string; onNodeMenu?: NodeMenuHandler
}) {
  const [portrait, setPortrait] = useState(false)
  useLayoutEffect(() => {
    const query = matchMedia('(max-width: 700px) and (orientation: portrait)')
    const resize = () => setPortrait(query.matches)
    resize()
    query.addEventListener('change', resize)
    return () => query.removeEventListener('change', resize)
  }, [])
  // Metrics and heartbeat changes must not rerun the layout or wire routing.
  const signature = JSON.stringify([[...depths], links.map(({ from, to }) => [from, to])])
  const { layout, wires } = useMemo(() => {
    const layout = ringLayout(current, depths, links, portrait)
    return { layout, wires: ringWires(layout, links) }
  }, [current, signature, portrait])
  const [hover, setHover] = useState<string>()
  const [focus, setFocus] = useState<string>()
  const active = hover ?? focus
  const inspected = byId.get(active ?? current) ?? byId.get(current)
  const { cx, cy, width, height, cards, rings } = layout
  return <div className={portrait ? 'mesh-rings is-portrait' : 'mesh-rings'} role="group" aria-label={uiText("以当前节点为中心，{0} 个节点，{1} 条链路", cards.length, links.length)}
    style={{ width, height }}>
    {statsSlot && inspected && createPortal(<>
      <strong title={inspected.name}>{inspected.name}</strong>
      <NodeResourceStats sample={resources.get(inspected.id)} online={inspected.status === 'online'} />
    </>, statsSlot)}
    <svg className="mesh-connections" aria-hidden="true">
      {rings.map(({ rx, ry }) => <ellipse key={rx} cx={cx} cy={cy} rx={rx} ry={ry} className="mesh-orbit" />)}
      {links.map(({ id, from, to, kind, pending }) => {
        const line = wires.get(from + '/' + to)
        if (!line) return null
        const path = line.map(({ x, y }, i) => `${i ? 'L' : 'M'} ${x} ${y}`).join(' ')
        const highlighted = active === from || active === to
        return <g key={id} data-from={from} data-to={to}
          className={`mesh-link-${kind}${pending ? ' mesh-link-pending' : ''}${highlighted ? ' is-lit' : ''}`}>
          <Wire from={byId.get(from)} to={byId.get(to)} path={path} points={line} kind={kind} pending={pending} />
        </g>
      })}
    </svg>
    {cards.map(({ id, left, top, width, height }) => {
      const node = byId.get(id)
      return <div key={id} className="mesh-orbit-card" style={{ left, top, width, height }}
        onMouseEnter={() => setHover(id)} onMouseLeave={() => setHover(undefined)}
        onFocus={() => setFocus(id)} onBlur={() => setFocus(undefined)}>
        {node ? <MapNode node={node} marker plotted selected={target === id} onNodeMenu={onNodeMenu} />
          : <MapRelay id={id} alternative={false} />}
      </div>
    })}
  </div>
}

export function NetworkMap({ mini = false, compact = false, rings = false, statsSlot, target, alternative, onPick, onNodeMenu }: {
  statsSlot?: HTMLElement | null
  mini?: boolean; compact?: boolean; rings?: boolean; target?: string; alternative?: readonly string[]; onPick?: (id: string) => void
  onNodeMenu?: NodeMenuHandler
}) {
  const { nodes, current, paths, depths: rememberedDepths, edges } = useNetworkMemory(!onPick)
  const resources = useNodeResources(nodes, !mini)
  if (!current) return <div className="mesh-map"><p className="mesh-map-message">{uiText("正在读取本机节点…")}</p></div>

  const { depths, alternativeOnly, links } = reportedLinks(nodes, current, paths, rememberedDepths, edges, target, alternative)
  const levels = new Map<number, string[]>()
  const byId = new Map(nodes.map((node) => [node.id, node]))
  for (const [id, depth] of [...depths].sort(([, a], [, b]) => a - b)) {
    const level = levels.get(depth)
    if (level) level.push(id)
    else levels.set(depth, [id])
  }
  return <div className={`mesh-map${mini ? ' mesh-map-mini' : ''}${compact ? ' mesh-map-compact' : ''}`}>
    {alternative && <div className="mesh-map-legend"><span><i />{uiText("活动路径")}</span><span><i className="is-alternative" />{uiText("已验证备路")}</span></div>}
    <NetworkCanvas mini={mini} compact={compact} current={current.id}
      label={mini ? uiText("节点关系画布") : compact ? uiText("节点连接拓扑画布") : uiText("网络拓扑画布")}>
      {mini ? <NetworkPreview current={current} levels={levels} byId={byId} links={links} paths={paths} />
        : rings && !alternative && !onPick ? <NodeRings current={current.id} depths={depths} links={links} byId={byId}
          resources={resources} target={target} onNodeMenu={onNodeMenu} statsSlot={statsSlot} />
        : <div className="mesh-graph" role="group" aria-label={uiText("已报告的网络拓扑，{0} 个节点，{1} 条链路", depths.size, links.length)}
          style={compact ? { '--mesh-level-count': levels.size } as CSSProperties : undefined}>
          <Connections byId={byId} links={links} />
          {[...levels].map(([depth, members]) => <section className="mesh-level" key={depth}>
            <h4 title={uiText("按连接关系排列；实际活动路径与跳数请查看节点的路径诊断")}>{depth === 0 ? uiText("当前节点") : uiText("第 {0} 层", depth)}</h4>
            <div className="mesh-level-nodes">{members.map((id) => {
              const node = byId.get(id)
              return node ? <MapNode key={id} node={node} sample={resources.get(id)} plotted selected={id === target}
                selectTarget={!compact} onPick={onPick} onNodeMenu={onNodeMenu} />
                : <MapRelay key={id} id={id} alternative={alternativeOnly.has(id)} />
            })}</div>
          </section>)}
        </div>}
    </NetworkCanvas>
  </div>
}

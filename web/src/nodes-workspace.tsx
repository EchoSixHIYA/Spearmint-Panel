import { uiText } from './i18n'
import { lazy, Suspense, useEffect, useLayoutEffect, useRef, useState, type FormEvent } from 'react'
import { createPortal } from 'react-dom'
import { useConsole, refreshConsole, type NodeView, type Preferences } from './console-data'
import { FlowLegend, GraftLegend, NetworkMap, type NodeMenuAnchor } from './network-map'
import { NodeInspector } from './workspace-pages'
import { GroveCard } from './grove-auth'
import { SeedsPage } from './console-pages'
import { savedSeedSource } from './seed-wizard'
import { VoterDialog } from './grove-voters'
import { groveServiceRegistrationHref, nodeResourcesTarget, seedProgressTarget, showMobileNodes } from './grove-navigation'
import { ApiError } from './api'
import { workspace, workspaceError, returnRoute, withReturn } from './workspace-api'
import { Badge, Icon, Loading, Modal, shortId } from './ui'
import './nodes-workspace.css'

const QuickSSH = lazy(() => import('./quick-ssh'))
const validNode = (value?: string | null) => !!value && /^spm1-[a-f0-9]{64}$/.test(value)
const modeNames: Record<string, string> = { get network() { return uiText("路径诊断") }, get detail() { return uiText("节点详情") }, get seed() { return uiText("播种新节点") } }
type Menu = { node: NodeView; anchor: NodeMenuAnchor }

function WakeDialog({ node, close }: { node: NodeView; close: () => void }) {
  const { networkNodes, session, onUnauthorized } = useConsole()
  const [senders] = useState(() => networkNodes.filter(n => n.id !== node.id && !n.peer?.graft && (n.local || n.status === 'online'))
    .sort((a, b) => Number(b.local) - Number(a.local)))
  const [sender, setSender] = useState<NodeView>()
  const candidates = useRef<NodeView[]>([])
  const active = useRef<AbortController | null>(null)
  const searching = useRef<Promise<void> | null>(null)
  const [stage, setStage] = useState<'checking' | 'ready' | 'missing' | 'sending' | 'sent' | 'error'>('checking')
  const [message, setMessage] = useState('')
  const online = networkNodes.some(n => n.id === node.id && n.status === 'online')
  useEffect(() => {
    const controller = new AbortController()
    active.current = controller
    const available: NodeView[] = []
    candidates.current = available
    let index = 0
    async function find() {
      while (available.length < 3 && index < senders.length && !controller.signal.aborted) {
        const next = senders[index++]
        try {
          const result = await workspace<{ available: boolean }>(next.local ? 'local' : next.id, session, 'wake',
            { node_id: node.id, send: false }, controller.signal)
          if (result.available && available.length < 3 && !controller.signal.aborted) {
            available.push(next)
            if (available.length === 1) {
              setSender(next)
              setStage('ready')
            }
          }
        } catch (error) {
          if (error instanceof ApiError && error.status === 401) { onUnauthorized(); return }
          if (!controller.signal.aborted && !available.length) setMessage(workspaceError(error))
        }
      }
    }
    if (!online) {
      setStage('checking')
      searching.current = Promise.all([find(), find(), find()]).then(() => {
        if (!controller.signal.aborted && !available.length) setStage('missing')
      })
    }
    return () => controller.abort()
  }, [node.id, session.csrf_token, online, senders])
  async function send() {
    const signal = active.current?.signal
    if (!sender || stage !== 'ready' || !signal || signal.aborted) return
    setStage('sending')
    setMessage('')
    try {
      let failure: ApiError | undefined
      for (const next of candidates.current) {
        if (signal.aborted) return
        setSender(next)
        try {
          const result = await workspace<{ sent?: boolean }>(next.local ? 'local' : next.id, session, 'wake',
            { node_id: node.id, send: true }, signal)
          if (result.sent) { setStage('sent'); return }
        } catch (error) {
          if (!(error instanceof ApiError) || !['WAKE_FAILED', 'OFFLINE', 'NO_ROUTE'].includes(error.code || '')) throw error
          failure = error
        }
        // A fast failure can beat the availability replies from the other senders.
        if (candidates.current.at(-1) === next && !signal.aborted) await searching.current
      }
      if (signal.aborted) return
      if (failure) throw failure
      setStage('missing')
    } catch (error) {
      if (signal.aborted) return
      if (error instanceof ApiError && error.status === 401) onUnauthorized()
      setStage('error')
      setMessage(error instanceof ApiError && error.code === 'WAKE_WAIT' ? uiText("请间隔 10 秒后再试。")
        : error instanceof ApiError && error.code === 'WAKE_FAILED' ? uiText("发送失败，请检查发送节点的网络。") : workspaceError(error))
    }
  }
  return <Modal title={uiText("网络唤醒") + ' · ' + node.name} onClose={close}>
    <div aria-live="polite">
      {online ? <Badge tone="green">{uiText("节点已上线")}</Badge>
        : stage === 'checking' ? <Loading label={uiText("正在查找同一局域网内的在线节点…")} />
        : stage === 'missing' ? <><p>{uiText("没有找到可发送唤醒包的节点。请让两台设备升级后在同一局域网内直连一次，并保持其中一台在线。")}</p>{message && <small>{message}</small>}</>
        : stage === 'error' ? <p>{message}</p>
        : stage === 'sent' ? <p>{uiText("已通过 {0} 发送唤醒包，正在等待目标上线。", sender?.name ?? '')}</p>
        : <><p>{uiText("优先由 {0} 代发，发送失败时自动尝试同一局域网的其他节点。", sender?.name ?? '')}</p>
          <p className="muted">{uiText("目标设备需要接通电源，并在固件和网卡中启用 Wake-on-LAN。")}</p>
          <button className="btn btn-primary" disabled={stage !== 'ready'} onClick={() => void send()}>
            <Icon name="sprout" size={16} />{uiText("发送唤醒包")}</button></>}
    </div>
  </Modal>
}

function NodeMenu({ node, anchor, close, voting, wake }: Menu & { wake: () => void; close: (restore?: boolean) => void; voting: () => void }) {
  const ref = useRef<HTMLDivElement>(null)
  const external = node.peer?.graft
  const items = external && !external.management ? [
    { label: uiText("查看节点服务"), icon: 'layers', route: `#/nodes/${node.id}?tab=services` },
    { label: uiText("资源与趋势"), icon: 'activity', route: `#/nodes/${node.id}/resources` },
    { label: uiText("管理嫁接"), icon: 'git-merge', route: '#/federation', section: true },
  ] : [
    { label: uiText("节点资料与备注"), icon: 'info', route: `#/nodes/${node.id}` },
    { label: uiText("查看节点服务"), icon: 'layers', route: `#/nodes/${node.id}?tab=services` },
    { label: uiText("资源与趋势"), icon: 'activity', route: `#/nodes/${node.id}/resources` },
    { label: uiText("登记服务"), icon: 'plus', route: groveServiceRegistrationHref(node.id) },
    { label: uiText("打开终端与文件"), icon: 'terminal', route: `#/ssh/${node.id}`, section: true },
    ...(!external ? [{ label: uiText("从此节点播种"), icon: 'sprout', route: `#/seeds?source=${node.id}` }] : []),
    ...(!node.local ? [{ label: uiText("路径诊断"), icon: 'route', route: `#/topology/${node.id}` }] : []),
    ...(!external ? [{ label: uiText("版本与更新"), icon: 'package', route: `#/updates/${node.id}` }] : []),
    ...(!external && showMobileNodes ? [{ label: uiText("移动节点"), icon: 'wind', route: '#/pollen', planned: true, section: true }] : []),
    { label: uiText("嫁接"), icon: 'git-merge', route: '#/federation' },
  ]
  useLayoutEffect(() => {
    const menu = ref.current
    if (!menu) return
    menu.style.left = `${Math.max(12, Math.min(anchor.x, innerWidth - menu.offsetWidth - 12))}px`
    menu.style.top = `${Math.max(12, Math.min(anchor.y, innerHeight - menu.offsetHeight - 12))}px`
    menu.querySelector<HTMLElement>('[role="menuitem"]')?.focus()
  }, [anchor])
  useEffect(() => {
    const outside = (event: PointerEvent) => { if (!ref.current?.contains(event.target as Node)) close() }
    const dismiss = (event: Event) => { if (!(event.target instanceof Node) || !ref.current?.contains(event.target)) close() }
    document.addEventListener('pointerdown', outside)
    window.addEventListener('resize', dismiss)
    window.addEventListener('scroll', dismiss, true)
    return () => {
      document.removeEventListener('pointerdown', outside)
      window.removeEventListener('resize', dismiss)
      window.removeEventListener('scroll', dismiss, true)
    }
  }, [close])
  return createPortal(<div ref={ref} className="node-context-menu" role="menu" aria-label={uiText("{0}的操作菜单", node.name)}
    onKeyDown={event => {
      if (event.key === 'Escape' || event.key === 'Tab') { event.preventDefault(); event.stopPropagation(); close(true); return }
      if (!['ArrowDown', 'ArrowUp', 'Home', 'End'].includes(event.key)) return
      event.preventDefault(); event.stopPropagation()
      const controls = [...ref.current!.querySelectorAll<HTMLElement>('[role="menuitem"]')]
      const index = controls.indexOf(document.activeElement as HTMLElement)
      controls[event.key === 'Home' ? 0 : event.key === 'End' ? controls.length - 1
        : (index + (event.key === 'ArrowDown' ? 1 : -1) + controls.length) % controls.length]?.focus()
    }}>
    <div className="node-context-title" title={node.name}>{node.name}<small>{node.peer?.graft?.name || (node.local ? uiText("当前节点") : uiText("Grove 成员"))}</small></div>
    {!node.local && !external && node.status !== 'online' && <a href="#/nodes" role="menuitem"
      onClick={event => { event.preventDefault(); close(); wake() }}><Icon name="sprout" size={16} /><span>{uiText("网络唤醒")}</span></a>}
    {!node.peer?.graft && <a href="#/nodes" role="menuitem" onClick={event => { event.preventDefault(); close(); voting() }}><Icon name="shield" size={16} /><span>{uiText("投票资格")}</span></a>}
    {items.map(item => <a key={item.label} role="menuitem" className={item.section ? 'node-menu-section' : undefined}
      href={withReturn(item.route, '#/nodes')} onClick={event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return
        event.preventDefault(); close(); location.hash = withReturn(item.route, '#/nodes')
      }}><Icon name={item.icon} size={16} /><span>{item.label}</span>{item.planned && <Badge tone="amber">{uiText("规划中")}</Badge>}</a>)}
  </div>, document.body)
}

export function NodesWorkspace({ page, nodeId, onSave }: {
  page: string; nodeId?: string; onSave: (preferences: Preferences) => void
}) {
  const { networkNodes: listedNodes, local, session, onUnauthorized, groveDetails, groveError, directoryCurrent } = useConsole()
  const [nodeAccess, setNodeAccess] = useState(() => new URLSearchParams(location.hash.split('?')[1]).get('join') === '1')
  const [menu, setMenu] = useState<Menu>()
  const [statsSlot, setStatsSlot] = useState<HTMLDivElement | null>(null)
  const [wakeNode, setWakeNode] = useState<NodeView>()
  const [voterNode, setVoterNode] = useState<NodeView>()
  const [query, setQuery] = useState('')
  const [searchError, setSearchError] = useState('')
  const search = useRef<HTMLInputElement>(null)
  const routeHash = location.hash
  useEffect(() => { setMenu(undefined) }, [routeHash])
  const params = new URLSearchParams(location.hash.split('?')[1])
  const progress = page === 'seeds' ? seedProgressTarget(location.hash) : undefined
  const source = params.get('source')
  const target = page === 'seeds' ? progress?.nodeId || (validNode(source) ? source! : savedSeedSource() || local.data?.node_id)
    : validNode(nodeId) ? nodeId : undefined
  const selected = listedNodes.find(node => node.id === target)
  const mode = page === 'topology' && target ? 'network'
    : page === 'nodes' && target ? 'detail' : page === 'seeds' ? progress ? 'progress' : 'seed' : undefined
  const title = mode === 'progress' ? uiText("新节点接入状态")
    : `${selected?.name || (target ? shortId(target) : uiText("当前节点"))} · ${modeNames[mode || ''] || ''}`
  const inspectorTab = mode === 'network' ? 'network' : mode === 'detail'
    ? (nodeResourcesTarget(location.hash.split('?')[0]) ? 'resources' : params.get('tab') || 'overview') : undefined
  const dialogKey = `${mode}/${target}/${inspectorTab || ''}`
  function closeMenu(restore = false) { if (restore) menu?.anchor.trigger.focus(); setMenu(undefined) }
  function find(event: FormEvent) {
    event.preventDefault()
    const value = query.trim().toLocaleLowerCase()
    const node = value && (listedNodes.find(node => node.name.toLocaleLowerCase() === value || node.id.toLocaleLowerCase() === value)
      || listedNodes.find(node => `${node.name} ${node.id}`.toLocaleLowerCase().includes(value)))
    if (!node) { setSearchError(value ? uiText("没有找到匹配的节点。") : uiText("请输入节点名称或标识。")); return }
    const rect = search.current!.getBoundingClientRect()
    setSearchError(''); setMenu({ node, anchor: { x: rect.left, y: rect.bottom + 6, trigger: search.current! } })
  }
  return <>
    <section className="hero-garden overview-network nodes-network" aria-labelledby="page-title">
      <header className="overview-network-heading">
        <div><div className="hero-kicker"><span className="pulse-dot" />{uiText("网络拓扑")}</div><h1 id="page-title" tabIndex={-1}>{uiText("节点管理")}</h1>
          <p>{uiText("悬停查看资源 · 右键打开菜单 · 拖动画布 · Ctrl + 滚轮缩放")} <FlowLegend /></p></div>
        <div className="overview-network-actions"><button className="btn btn-ghost nodes-refresh" aria-label={uiText("刷新节点状态")} onClick={refreshConsole}><Icon name="refresh" size={16} /></button>
          {session.grove && groveDetails?.issuer_retired && <a className="btn btn-ghost" href="#/governance"><Icon name="shield" size={15} />{uiText("投票与分裂")}</a>}
          <button className="btn btn-white" onClick={() => setNodeAccess(true)}><Icon name="link" size={15} />{groveDetails?.configured ? uiText("邀请节点") : uiText("设置 Grove")}</button>
          <a className="btn btn-white" href={withReturn(`#/seeds${local.data?.node_id ? `?source=${local.data.node_id}` : ''}`, '#/nodes')}><Icon name="plus" size={15} />{uiText("添加节点")}</a></div>
      </header>
      <GraftLegend nodes={listedNodes} />
      <div className="nodes-network-tools"><span>{listedNodes.length ? uiText("{0} 个节点 · {1} 个当前连通", listedNodes.length, listedNodes.filter(node => node.status === 'online').length) : uiText("Grove 网络")}</span>
        <div className="nodes-ring-stats" ref={setStatsSlot} />
        <form onSubmit={find} className="nodes-network-search"><Icon name="search" size={15} /><input ref={search} type="search" aria-label={uiText("查找节点")} list="nodes-search-options"
          value={query} onChange={event => { setQuery(event.target.value); setSearchError('') }} placeholder={uiText("查找节点，回车打开操作…")} />
          <datalist id="nodes-search-options">{listedNodes.map(node => <option key={node.id} value={node.name}>{shortId(node.id)}</option>)}</datalist></form>
      </div>
      {searchError && <p className="nodes-search-error" role="status">{searchError}</p>}
      <div className="overview-network-main nodes-network-canvas"><NetworkMap compact rings statsSlot={statsSlot} target={target} onNodeMenu={(node, anchor) => setMenu({ node, anchor })} /></div>
    </section>
    {wakeNode && <WakeDialog node={wakeNode} close={() => setWakeNode(undefined)} />}
    {menu && <NodeMenu {...menu} close={closeMenu} wake={() => setWakeNode(menu.node)} voting={() => setVoterNode(menu.node)} />}
    {voterNode && <VoterDialog node={voterNode} close={() => setVoterNode(undefined)} />}
    {nodeAccess && <Modal title={groveDetails?.configured ? uiText("邀请节点加入 Grove") : uiText("创建或加入 Grove")} onClose={() => setNodeAccess(false)}>
      <GroveCard data={groveDetails} error={groveError} session={session} onUnauthorized={onUnauthorized} directoryCurrent={directoryCurrent} mode="nodes" openJoin={!groveDetails?.configured} />
    </Modal>}
    {mode && <Modal key={dialogKey} title={title} className={`nodes-workspace-dialog is-${mode}`} onClose={() => { location.hash = returnRoute('#/nodes') }}>
      {(mode === 'detail' || mode === 'network') && target && <NodeInspector nodeId={target} onSave={onSave} embedded initialTab={inspectorTab} />}
      {(mode === 'seed' || mode === 'progress') && (target || progress ? <SeedsPage key={target || 'progress'} embedded sourceId={mode === 'seed' ? target : undefined}
        progressOrigin={progress?.origin} progressNodeId={progress?.nodeId} /> : <Loading label={uiText("正在读取本机节点…")} />)}
    </Modal>}
  </>
}

export function NodeTerminalDialogs({ target }: { target?: string }) {
  const { networkNodes: listedNodes } = useConsole()
  const [retained, setRetained] = useState<string[]>([])
  const targets = target && validNode(target) && !retained.includes(target) ? [...retained, target] : retained
  function retain(nodeId: string, keep: boolean) {
    setRetained(current => {
      if (current.includes(nodeId) === keep) return current
      return keep ? [...current, nodeId] : current.filter(id => id !== nodeId)
    })
  }
  return targets.map(nodeId => <Modal key={nodeId} title={uiText("{0} · 终端与文件", listedNodes.find(node => node.id === nodeId)?.name || shortId(nodeId))}
    className="nodes-workspace-dialog is-terminal" open={nodeId === target} dismissOnEscape={false} closeLabel={uiText("收起终端")}
    onClose={() => { location.hash = returnRoute('#/nodes') }}>
    <Suspense fallback={<Loading label={uiText("正在打开终端…")} />}>
      <QuickSSH targetId={nodeId} visible={nodeId === target} onRetain={keep => retain(nodeId, keep)} />
    </Suspense>
  </Modal>)
}

import { currentLocale, saveLocale, uiText } from './i18n'
import { DisplayOptions } from './display-options'
import { GraftLegend } from './network-map'
import { useEffect, useState, type FormEvent } from 'react'
import { ApiError, api, READ_TIMEOUT_MS, timestamp } from './api'
import { eventLabel, refreshConsole, useConsole, type AuditEntry, type NodeView, type PeerReputation, type Preferences } from './console-data'
import { meshPathError, OwnerRegistrationLink, PeerDirectory, RouteDetails, RouteObservations, RouteSelectionStatus } from './remote'
import { Badge, bytes, CopyValue, duration, EmptyState, GardenArt, Icon, Loading, Metric, Modal, NodeConnectionBadge, Notice, PageHeading, Panel, shortId, Tabs } from './ui'
import { drivers, ServiceState } from './services'
import { NetworkMap } from './network-map'
import { NodeQuarantine } from './node-quarantine'
import { PolicyEvidence } from './policy-evidence'
import { useGroveDirectorySync } from './grove-auth'
import { httpsPanelAddress } from './grove-directory'
import { groveServiceRegistrationHref, nodeResourcesHref, seedProgressHref } from './grove-navigation'
import { SeedConnectionProgress } from './seed-deployment'
import { SeedWizard } from './seed-wizard'
import { connectionGroup, connectionLabels, countConnections, meshEndpointLabel, nodeConnectionGroup, pathLabel, reachabilityLabel, reportedPath, type ConnectionGroup } from './connection-status'
import { hostResources, hostSampleCurrent, resourceWarningPercent, type HostResource } from './host-resources'
import { HostResourceTrend } from './host-resource-trend'
import { nodeIcon, nodeIcons, nodeTypes, type NodeIcon, type NodeProfile, type NodeType } from './node-types'

const connectionFilters = Object.keys(connectionLabels) as ConnectionGroup[]

function RoutePath({ path, names }: { path: string[]; names: ReadonlyMap<string, string> }) {
  return <ol className="real-route">{path.map((id, index) => <li key={`${id}-${index}`}>
    <span aria-hidden="true">{index + 1}</span><strong>{names.get(id) || shortId(id)}</strong>
  </li>)}</ol>
}

function PathStatus({ node, names }: { node: NodeView; names: ReadonlyMap<string, string> }) {
  if (node.activePath) return <RoutePath path={node.activePath} names={names} />
  switch (node.status) {
    case 'online': return <p className="muted">{uiText("路径待报告")}</p>
    case 'idle': return <p className="muted">{uiText("空闲会话已关闭，可按需重新建立。")}</p>
    case 'probing': return <p className="muted">{node.peer?.route_diagnostics?.switch_reason === 'idle'
      ? uiText("正在恢复连接。") : uiText("当前节点正在寻找可用路径。")}</p>
    default: return <p className="muted">{uiText("暂无活动路径")}</p>
  }
}

// A directory origin identifies the panel. It does not prove that this browser
// can reach the web listener. Mesh ports must never be used to infer HTTPS.
export function PanelEndpoint({ local, registered, stale }: { local: boolean; registered?: string; stale?: boolean }) {
  const address = httpsPanelAddress(registered)
  const current = local ? httpsPanelAddress(location.origin) : undefined
  return <>
    {current && <div><dt>{uiText("当前访问地址")}</dt><dd><CopyValue value={current} /></dd></div>}
    {(!current || (!!address && address !== current)) && <div>
      <dt>{stale ? uiText("上次同步的面板地址") : uiText("登记的面板地址")}</dt>
      <dd>{address ? <>
        <CopyValue value={address} />
        <div className="muted tiny">{uiText("登记地址不保证可以从公网打开。Mesh 连接使用独立端口。")}</div>
      </> : uiText("暂无面板地址")}</dd>
    </div>}
  </>
}

function NodeAddresses({ node, directoryCurrent }: { node: NodeView; directoryCurrent: boolean }) {
  const peer = node.peer
  const live = node.status === 'online' && peer?.neighbor_use?.connected !== false ? peer?.connected_ip : undefined
  const endpoint = node.status !== 'unknown' && peer?.enabled && peer.automatic_endpoint
    ? meshEndpointLabel(...peer.automatic_endpoint) : undefined
  const fixed = meshEndpointLabel(peer?.source_ip, peer?.port)
  return <dl className="facts">
    <PanelEndpoint local={node.local} registered={node.memberOrigin} stale={!directoryCurrent} />
    {fixed && <div><dt>{uiText("固定 Mesh 地址")}</dt><dd>{fixed}</dd></div>}
    {endpoint && <div><dt>{uiText("发现的 Mesh 端点")}</dt><dd>{endpoint}</dd></div>}
    {!node.local && <div><dt>{uiText("直连对端 IP")}</dt><dd>{live || uiText("暂无观测")}</dd></div>}
  </dl>
}

function NodeIndicator({ node }: { node: NodeView }) {
  const group = nodeConnectionGroup(node)
  const tone = group === 'connected' ? 'online' : group === 'unreachable' ? 'offline' : group === 'idle' || group === 'observed' ? 'dormant' : ''
  return <span className={`indicator ${tone}`} aria-hidden="true" />
}

export function NodeHelp({ onClose }: { onClose: () => void }) {
  return <Modal title={uiText("让新节点加入 Grove")} onClose={onClose}>
    <ol className="setup-steps">
      <li><span>1</span><div><h3>{uiText("通过 SSH 安装并启动")}</h3><p>{uiText("在节点播种页选择已配置的设备，由 Spearmint 分发对应平台的原生包并启动。")}</p></div></li>
      <li><span>2</span><div><h3>{uiText("确认加入 Grove")}</h3><p>{uiText("在目标设备完成首次配置，再到签发节点核对回执中的 Node ID 和面板地址并确认。")}</p></div></li>
      <li><span>3</span><div><h3>{uiText("建立 Mesh 并共享服务")}</h3><p>{uiText("配置邻居互信后，在服务所属节点选择导出范围和允许的操作。")}</p></div></li>
    </ol>
    <a href="#/seeds" className="btn btn-primary btn-full" onClick={onClose}>{uiText("打开节点播种")}<Icon name="arrow-right" size={16} /></a></Modal>
}

export function NodeMini({ item }: { item: NodeView }) {
  const evidence = reachabilityLabel(item)
  return <a className="node-mini" href={`#/nodes/${item.id}`}><span className="node-mini-icon"><Icon name={nodeIcon(item)} size={20} /><NodeIndicator node={item} /></span>
    <span className="node-mini-content"><strong>{item.name}</strong><small>{item.local ? uiText("当前节点") : pathLabel(item.activePath) ?? uiText("远程节点")}</small>
      {evidence && <small>{evidence}</small>}</span>
    <span className="node-mini-end"><NodeConnectionBadge node={item} /><Icon name="chevron-right" size={15} /></span></a>
}

function AuditList({ entries }: { entries: AuditEntry[] }) {
  return entries.length ? <div className="activity-list">{entries.map((entry) => <div key={entry.id} className="activity-row"><span className={`activity-ico ${entry.event.includes('session') ? 'purple' : ''}`}><Icon name={entry.event.includes('session') ? 'shield-check' : 'activity'} size={17} /></span>
    <div className="activity-content"><strong>{eventLabel(entry.event)}</strong><small>{entry.actor} · {timestamp(entry.recorded_at)}</small></div></div>)}</div>
    : <EmptyState icon="leaf" title={uiText("花园里暂时很安静")}>{uiText("新的登录、配置变更和服务操作会显示在这里。")}</EmptyState>
}

export function OverviewPage() {
  const { admin, services, audit, networkNodes } = useConsole()
  return <>
    <section className="hero-garden overview-network" aria-labelledby="page-title">
      <header className="overview-network-heading">
        <div><div className="hero-kicker"><span className="pulse-dot" />{uiText("集群总览")}</div>
          <h1 tabIndex={-1} id="page-title">{uiText("Grove 网络")}</h1>
          <p>{uiText("拖动画布 · Ctrl + 滚轮缩放")}</p></div>
        <div className="overview-network-actions">
          <a className="overview-topology-link" href="#/topology">{uiText("查看网络拓扑")}<Icon name="arrow-up-right" size={15} /></a>
          {admin && <a className="btn btn-white" href="#/seeds"><Icon name="plus" size={16} />{uiText("部署新节点")}</a>}
        </div>
      </header>
      <GraftLegend nodes={networkNodes} />
      <div className="overview-network-layout">
        <div className="overview-network-main" aria-label={uiText("节点连接拓扑")}><NetworkMap compact /></div>
        <aside className="overview-network-mini" aria-labelledby="overview-node-map-title">
          <h2 id="overview-node-map-title">{uiText("节点关系")}</h2>
          <NetworkMap mini />
          <div className="overview-network-legend"><span><i />{uiText("当前节点")}</span><span><i />{uiText("已连接")}</span></div>
        </aside>
      </div>
    </section>
    {admin && <div className="columns-2">
        <Panel title={uiText("本机服务")} action={<a className="panel-link" href="#/services/local">{uiText("服务管理")}<Icon name="arrow-up-right" size={14} /></a>}>
          {services.error ? <Notice tone="amber">{uiText("暂时无法读取本机服务。")}{services.error}</Notice>
            : !services.data ? <Loading label={uiText("正在读取本机服务…")} />
            : !services.data.length ? <EmptyState title={uiText("本机还没有登记服务")} action={<a href={groveServiceRegistrationHref()} className="btn btn-primary">
              {uiText("登记第一个服务")}<Icon name="arrow-right" size={15} /></a>} />
            : services.data.slice(0, 4).map((service) => <a key={service.id} className="service-mini" href={`#/services/${service.id}`}>
              <span className="service-symbol"><Icon name={service.driver === 'docker' ? 'package' : 'terminal'} size={18} /></span>
              <span className="node-mini-content"><strong>{service.name}</strong><small>{drivers[service.driver]}</small></span>
              <span><ServiceState observation={service.observation} /></span>
            </a>)}
        </Panel>
      <Panel title={uiText("花园动态")} action={<a className="panel-link" href="#/audit">{uiText("活动记录")}<Icon name="arrow-up-right" size={14} /></a>}>{audit.data ? <AuditList entries={audit.data.slice(0, 4)} /> : <Loading />}</Panel>
    </div>}
  </>
}

export function ResourceBars() {
  const { metrics } = useConsole()
  const data = metrics.data
  const current = !metrics.error && hostSampleCurrent(data, Date.now())
  const values: HostResource[] = [{ id: 'cpu', label: uiText("CPU 使用率"), percent: data?.cpu_percent, icon: 'cpu' },
    ...hostResources(data)]
  return <div className="resource-bars">
    {metrics.error && <p className="error" role="alert">{metrics.error}</p>}
    {!current && data?.sampled_at != null && <p className="muted">{uiText("上次采样于")} {timestamp(data.sampled_at)}</p>}
    {values.map(({ id, label, percent, icon, available, total }) => <div className="resource-row" key={id}>
      <div><span><Icon name={icon} size={15} />{label}</span><strong>{percent == null ? uiText("暂无采样")
        : `${percent.toFixed(1)}%${available != null && total != null ? " " + uiText("· 可用 {0} / {1}", bytes(available), bytes(total)) : ''}`}</strong></div>
      {percent != null && <div className="progress"><span className={current && percent >= resourceWarningPercent ? 'warning' : 'green'}
        style={{ width: `${Math.max(0, Math.min(100, percent))}%`, opacity: current ? 1 : 0.45 }} /></div>}
    </div>)}
    <div className="resource-footer"><span><Icon name="clock" size={14} />{duration(data?.uptime_seconds)}</span>
      <span>{data?.network ? `↓ ${bytes(data.network.received_per_second)}/s · ↑ ${bytes(data.network.sent_per_second)}/s` : uiText("等待网络采样")}</span></div>
  </div>
}

function NodeResourceLink({ id, origin }: { id: string; origin?: string }) {
  return <a className="panel-link" href={`${origin ? `${origin}/` : ''}${nodeResourcesHref(id)}`}>
    {origin ? uiText("在所属面板查看资源") : uiText("查看资源趋势")}<Icon name={origin ? 'arrow-up-right' : 'arrow-right'} size={14} /></a>
}

function ReputationPanel({ observation }: { observation: PeerReputation }) {
  const { quotas } = observation
  return <Panel title={uiText("本机请求观察")} action={<Badge tone={observation.state === 'suspected' ? 'amber' : 'outline'}>
    {observation.state === 'suspected' ? uiText("暂时收紧配额") : uiText("常规配额")}</Badge>}>
    <dl className="facts">
      <div><dt>{uiText("近一分钟格式错误")}</dt><dd>{observation.invalid_requests}</dd></div>
      <div><dt>{uiText("本次运行限流次数")}</dt><dd>{observation.limited_requests}</dd></div>
      <div><dt>{uiText("正在处理的日志和证据请求")}</dt><dd>{observation.in_flight}</dd></div>
      <div><dt>{uiText("证据请求剩余配额")}</dt><dd>{quotas.evidence.remaining} / {quotas.evidence.limit}</dd></div>
      <div><dt>{uiText("日志请求剩余配额")}</dt><dd>{quotas.logs.remaining} / {quotas.logs.limit}</dd></div>
      {observation.restriction_seconds > 0 && <div><dt>{uiText("收紧配额剩余时间")}</dt><dd>{observation.restriction_seconds} {uiText("秒")}</dd></div>}
      {observation.last_invalid_method && <div><dt>{uiText("最近校验失败的请求")}</dt><dd><code>{observation.last_invalid_method}</code></dd></div>}
    </dl>
  </Panel>
}

function MemberDirectoryNotice() {
  const { grove, groveDetails, members, directoryCurrent, directoryLoading, directoryPending, directorySequence,
    session, onUnauthorized, local, memberPanelOrigins } = useConsole()
  const syncRealmId = !grove.error && groveDetails?.local_issuer === false && !groveDetails.frozen && !groveDetails.issuer_paused
    ? groveDetails.realm?.id : undefined
  const canCompare = !local.error && !!local.data && [...memberPanelOrigins.keys()].some(id => id !== local.data?.node_id)
  const { checking, sync, message } = useGroveDirectorySync(syncRealmId, session.csrf_token, onUnauthorized)
  if (!grove.data?.configured) return null
  return <div className="stack-small">
    {members && !directoryCurrent ? <Notice tone="amber">
      {groveDetails?.frozen ? uiText("Grove 身份服务等待恢复。")
        : groveDetails?.issuer_paused && !groveDetails.issuer_retired ? uiText("身份签发已暂停。") : ''}
      {uiText("显示上次同步的 Grove 成员目录")}{directorySequence === undefined ? '。' : " " + uiText("· 第 {0} 版", directorySequence)}
    </Notice> : directoryCurrent && directorySequence !== undefined ? <p className="muted">{uiText("Grove 成员目录 · 第")} {directorySequence} {uiText("版")}</p>
      : directoryPending ? <Notice>{uiText("等待首次同步 Grove 成员目录。当前显示本机及已登记的 Mesh 节点。")}</Notice>
      : !members && !directoryLoading && <Notice tone="amber">{uiText("暂时无法读取 Grove 成员目录。")}</Notice>}
    {(syncRealmId || canCompare) && <div className="button-row">
      {syncRealmId && <button type="button" className="btn btn-secondary btn-small" disabled={checking}
        onClick={() => void sync()}><Icon name="refresh" size={14} />{checking ? uiText("正在同步成员目录…") : uiText("同步成员目录")}</button>}
      {canCompare && <a className="text-link" href="#/maintenance">{uiText("查看平台更新")}<Icon name="arrow-right" size={14} /></a>}
    </div>}
    {message && <p className={message.error ? 'error' : 'muted'} role="status">{message.text}</p>}
  </div>
}

export function NodeNote({ nodeId, onSave }: { nodeId: string; onSave: (value: Preferences) => void }) {
  const { preferences, nodeNotes, nodeProfiles, networkNodes: listedNodes, session, grove } = useConsole()
  const [draft, setDraft] = useState<NodeProfile>()
  const [message, setMessage] = useState('')
  const [pending, setPending] = useState(false)
  const shared = !!grove.data?.realm
  const projected = listedNodes.find(n => n.id === nodeId)?.peer?.graft?.profile
  const profile = projected ?? nodeProfiles[nodeId]
  const stored = { note: projected?.note ?? nodeNotes[nodeId] ?? '', node_type: profile?.node_type ?? 'generic', icon: profile?.icon ?? 'auto' } satisfies NodeProfile
  const value = draft ?? stored
  const current = listedNodes.find(node => node.id === nodeId)
  useEffect(() => {
    if (draft && draft.note === stored.note && draft.node_type === stored.node_type && draft.icon === stored.icon) setDraft(undefined)
  }, [stored.note, stored.node_type, stored.icon, draft])
  function edit(change: Partial<NodeProfile>) { setDraft({ ...value, ...change }); setMessage('') }
  async function save(event: FormEvent) {
    event.preventDefault()
    setPending(true)
    try {
      if (shared) {
        const saved = await api<NodeProfile>(`/grove/node-profiles/${nodeId}`, { method: 'PUT', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
          body: JSON.stringify({ ...value, note: value.note.trim() }) })
        setDraft(saved)
        refreshConsole()
      } else {
        const browserNotes = { ...preferences.nodeNotes }
        if (value.note.trim()) browserNotes[nodeId] = value.note.trim()
        else delete browserNotes[nodeId]
        onSave({ ...preferences, nodeNotes: browserNotes,
          nodeProfiles: { ...preferences.nodeProfiles, [nodeId]: { node_type: value.node_type, icon: value.icon } } })
        setDraft(undefined)
      }
      setMessage(shared ? uiText("已保存，其他节点将自动同步") : uiText("已保存"))
    } catch {
      setMessage(uiText("暂时无法保存节点资料"))
    } finally { setPending(false) }
  }
  return <form className="stack-small" onSubmit={(event) => void save(event)}>
    <label className="field-label">{uiText("节点备注")}<input className="input" maxLength={80} value={value.note} placeholder={uiText("例如家中 NAS 或训练工作站")}
      onChange={(event) => edit({ note: event.target.value })} disabled={pending} /></label>
    <label className="field-label">{uiText("节点类型")}<select className="input" aria-label={uiText("节点类型")} value={value.node_type} onChange={event => edit({ node_type: event.target.value as NodeType })} disabled={pending}>
      {Object.entries(nodeTypes).map(([id, type]) => <option key={id} value={id}>{type.label}</option>)}
    </select></label>
    <fieldset className="node-profile-icons" disabled={pending}><legend>{uiText("节点图标")}</legend><div className="node-icon-options">
      {Object.entries(nodeIcons).map(([id, label]) => <label key={id} className={`node-icon-option${value.icon === id ? ' is-selected' : ''}`}>
        <input type="radio" name={`node-icon-${nodeId}`} value={id} checked={value.icon === id} onChange={() => edit({ icon: id as NodeIcon })} />
        <Icon name={id === 'auto' ? nodeIcon({ local: current?.local, nodeType: value.node_type, icon: 'auto' }) : id} size={21} /><span>{label}</span>
      </label>)}
    </div></fieldset>
    <p className="muted tiny">{shared ? uiText("备注、类型和图标会同步到整个 Grove。") : uiText("节点资料保存在当前浏览器。")}</p>
    <div className="button-row"><button className="btn btn-secondary" disabled={pending}>{pending ? uiText("正在保存…") : uiText("保存节点资料")}</button>
      {message && <span role="status">{message}</span>}</div>
  </form>
}

export function NodesPage({ nodeId, resources = false, onSave }: { nodeId?: string; resources?: boolean; onSave: (value: Preferences) => void }) {
  const { listedNodes, memberNodes, meshLoading, meshError, local, metrics, preferences, session, admin, directoryCurrent,
    directoryLoading, directoryPending, memberPanelOrigins, onUnauthorized } = useConsole()
  const [query, setQuery] = useState(''); const [filter, setFilter] = useState<ConnectionGroup | 'all'>('all'); const [help, setHelp] = useState(false); const [tab, setTab] = useState('overview')
  const [nodeScope, setNodeScope] = useState('members')
  const selected = listedNodes.find((node) => node.id === nodeId)
  if (nodeId) {
    if (!selected) return <><PageHeading eyebrow="INFRASTRUCTURE / NODE" title={uiText("节点详情")} description={uiText("读取节点身份与连接状态。")} />{meshLoading || directoryLoading ? <Loading /> : <Panel><EmptyState title={directoryPending ? uiText("等待首次同步成员目录") : uiText("未找到这个节点")} action={<a className="btn btn-secondary" href="#/nodes">{uiText("返回节点列表")}</a>}>{directoryPending ? uiText("同步完成后可查看 Grove 成员。") : uiText("该节点可能未登记，或你没有查看权限。")}</EmptyState></Panel>}</>
    const origin = selected.local ? undefined : memberPanelOrigins.get(selected.id)
    const memberOrigin = origin !== location.origin ? origin : undefined
    const openPanel = memberOrigin &&
      <a className="btn btn-secondary" href={`${memberOrigin}/`} target="_blank" rel="noopener noreferrer">
        <Icon name="arrow-up-right" size={15} />{uiText("打开节点面板")}
      </a>
    if (resources) return <>
      <a href={`#/nodes/${selected.id}`} className="back-link"><Icon name="arrow-left" size={15} />{uiText("返回节点概览")}</a>
      <PageHeading eyebrow="INFRASTRUCTURE / NODE" title={uiText("{0} · 主机资源", selected.name)} description={uiText("查看资源使用率与最近采样。")} />
      {selected.local ? <div className="stack"><Panel title={uiText("当前采样")}><ResourceBars /></Panel><HostResourceTrend /></div>
        : <Panel title={uiText("主机资源")}>{memberOrigin ? <NodeResourceLink id={selected.id} origin={memberOrigin} />
          : <EmptyState title={uiText("当前目录暂无此节点的面板入口")} />}</Panel>}
    </>
    if (!selected.local && !selected.peer) return <>
      <a href="#/nodes" className="back-link"><Icon name="arrow-left" size={15} />{uiText("返回节点列表")}</a>
      <PageHeading eyebrow="INFRASTRUCTURE / NODE" title={selected.name} description={uiText("从 Grove 成员目录读取的节点。")}>{openPanel}</PageHeading>
      <Panel title={uiText("Grove 成员")} action={<NodeConnectionBadge node={selected} />}>
        <dl className="facts"><div><dt>Node ID</dt><dd><CopyValue value={selected.id} /></dd></div></dl>
        <NodeAddresses node={selected} directoryCurrent={directoryCurrent} />
        {admin && <NodeNote key={selected.id} nodeId={selected.id} onSave={onSave} />}
        <p className="muted">{selected.status === 'unconfigured' ? uiText("当前节点还没有此成员的 Mesh 互联配置。")
          : directoryCurrent ? uiText("正在等待当前节点的 Mesh 状态。") : uiText("成员信息来自上次同步的目录。")}</p>
        <div className="button-row"><OwnerRegistrationLink nodeId={selected.id} />
          {memberOrigin && <NodeResourceLink id={selected.id} origin={memberOrigin} />}</div>
      </Panel>
    </>
    const peer = selected.peer
    const path = pathLabel(selected.activePath)
    const direct = selected.activePath?.length === 2
    const names = new Map(listedNodes.map(({ id, name }) => [id, name]))
    const observations = selected.observations
    return <><a href="#/nodes" className="back-link"><Icon name="arrow-left" size={15} />{uiText("返回节点列表")}</a><PageHeading eyebrow="INFRASTRUCTURE / NODE" title={selected.name} description={selected.local ? uiText("你当前连接的 Spearmint 节点。") : uiText("已登记的 Mesh 节点，其服务与权限由所属节点管理。")}>{openPanel}<button className="btn btn-secondary" onClick={refreshConsole}><Icon name="refresh" size={15} />{uiText("刷新状态")}</button></PageHeading>
      <div className="detail-identity"><span className="detail-identity-icon"><Icon name={nodeIcon(selected)} size={26} /></span><div className="detail-identity-tags"><NodeConnectionBadge node={selected} /><Badge tone="outline">{selected.local ? uiText("本机节点") : direct ? uiText("直连邻居") : uiText("远程节点")}</Badge><CopyValue value={selected.id} /></div></div>
      <Tabs label={uiText("节点详情")} current={tab} onChange={setTab} items={[{ id: 'overview', label: uiText("概览"), icon: 'layout-dashboard' }, { id: 'services', label: uiText("已授权服务"), icon: 'layers' }, { id: 'network', label: uiText("网络与身份"), icon: 'network' }]} />
      {tab === 'overview' && admin && <Panel title={uiText("节点资料")}><NodeNote key={selected.id} nodeId={selected.id} onSave={onSave} /></Panel>}
      {tab === 'overview' && <div className="columns-2"><Panel title={selected.local ? uiText("主机资源") : uiText("当前节点的连接状态")}
        action={selected.local && <NodeResourceLink id={selected.id} />}>{selected.local ? <ResourceBars /> : <>
        <NodeAddresses node={selected} directoryCurrent={directoryCurrent} />
        <dl className="facts">
          {peer?.host && <div><dt>{uiText("Mesh 证书主机")}</dt><dd>{peer.host}</dd></div>}
          <div><dt>{uiText("心跳 RTT")}</dt><dd>{selected.status === 'online' && peer?.rtt_ms != null ? `${peer.rtt_ms.toFixed(1)} ms` : uiText("暂无观测")}</dd></div>
          <div><dt>{uiText("传输加密")}</dt><dd>{(selected.status === 'online' && peer?.tls) || uiText("暂无会话信息")}</dd></div>
          <div><dt>{uiText("当前会话建链时间")}</dt><dd>{selected.status === 'online' && peer?.connected_at != null ? timestamp(peer.connected_at) : uiText("暂无活动会话")}</dd></div>
        </dl>
        <section className="topology-path" aria-label={uiText("从当前节点出发的路径")}>
          <h4>{uiText("从当前节点出发的路径")}{path && ` · ${path}`}</h4>
          <PathStatus node={selected} names={names} />
        </section>
        <div className="button-row">
          <a href={`#/topology/${encodeURIComponent(selected.id)}`} className="text-link">{uiText("查看此节点的拓扑")}<Icon name="arrow-right" size={15} /></a>
          {memberOrigin && <NodeResourceLink id={selected.id} origin={memberOrigin} />}
          {memberOrigin && peer?.enabled === true && peer.legacy === false && !['disabled', 'quarantined', 'unknown'].includes(selected.status) &&
            <a href={`#/deployments/${selected.id}`} className="text-link">{uiText("核对此节点的版本")}<Icon name="arrow-right" size={15} /></a>}
        </div>
      </>}</Panel>
        <Panel title={uiText("节点信息")}><dl className="facts"><div><dt>{uiText("显示名称")}</dt><dd>{selected.name}</dd></div><div><dt>{uiText("节点类型")}</dt><dd>{selected.local ? uiText("本机") : uiText("Mesh 成员")}</dd></div><div><dt>{uiText("运行系统")}</dt><dd>{selected.local ? `${local.data?.platform?.os || uiText("未知")} ${local.data?.platform?.architecture || ''}` : uiText("未通过当前接口发布")}</dd></div><div><dt>{uiText("执行后端")}</dt><dd>{selected.local ? local.data?.platform?.process_backend || uiText("未知") : uiText("由所属节点管理")}</dd></div>{selected.local && <div><dt>{uiText("主机运行时间")}</dt><dd>{duration(metrics.data?.uptime_seconds)}</dd></div>}</dl>
          {selected.local && <NodeAddresses node={selected} directoryCurrent={directoryCurrent} />}
        </Panel></div>}
      {tab === 'overview' && observations.length > 0 && <Panel title={uiText("邻居的可达观测")}>
        <RouteObservations observations={observations} names={names} />
      </Panel>}
      {tab === 'services' && <Panel title={uiText("已授权服务")}>{selected.local ? <><p className="muted">{uiText("管理本机已经登记的程序与容器。")}</p><a href="#/services" className="btn btn-primary">{uiText("打开服务管理")}<Icon name="arrow-right" size={15} /></a></> : peer && <PeerDirectory node={selected} memberOrigin={memberOrigin} session={session} onUnauthorized={onUnauthorized} />}</Panel>}
      {tab === 'network' && <div className="columns-2"><Panel title={uiText("稳定节点身份")}><p className="muted">{uiText("Node ID 标识节点身份，地址、位置和显示名称的变化不会替代它。")}</p><CopyValue value={selected.id} />{peer?.fingerprint && <><div className="divider" /><p className="muted">{uiText("已核对的证书指纹")}</p><CopyValue value={peer.fingerprint} /></>}</Panel><Panel title={uiText("网络状态")}><dl className="facts"><div><dt>{uiText("当前状态")}</dt><dd><NodeConnectionBadge node={selected} /></dd></div><div><dt>{uiText("成员准入")}</dt><dd>{selected.local ? uiText("当前节点") : peer?.enabled ? uiText("已启用") : uiText("已停用")}</dd></div><div><dt>Mesh ID</dt><dd>{peer?.mesh_id || uiText("本机身份独立保存")}</dd></div><div><dt>{uiText("中继使用")}</dt><dd>{peer?.routed ? uiText("已配置跨跳使用") : uiText("未配置跨跳使用")}</dd></div></dl><a href="#/topology" className="text-link">{uiText("查看网络拓扑")}<Icon name="arrow-right" size={15} /></a></Panel></div>}
      {tab === 'network' && !selected.local && peer?.local_quarantine !== undefined &&
        <NodeQuarantine key={selected.id} nodeId={selected.id} isolation={peer.local_quarantine} session={session} onUnauthorized={onUnauthorized} />}
      {tab === 'network' && peer?.local_reputation && <ReputationPanel observation={peer.local_reputation} />}
    </>
  }
  const otherNodes = listedNodes.filter((node) => !node.local && node.memberOrigin === undefined)
  const scopedNodes = memberNodes ? (nodeScope === 'members' ? memberNodes : otherNodes) : listedNodes
  const connections = countConnections(scopedNodes.filter((node) => !node.local))
  const search = query.trim().toLowerCase()
  const visible = scopedNodes.filter((node) => [node.name, node.id, node.memberOrigin, node.peer?.host,
    node.peer?.source_ip, node.peer?.display_host, node.peer?.connected_ip, node.peer?.automatic_endpoint?.[0]].join(' ').toLowerCase().includes(search)
    && (filter === 'all' || !node.local && filter === nodeConnectionGroup(node)))
  const filters = connectionFilters.filter((group) => group === filter || connections[group] > 0 || ['connected', 'idle', 'unreachable'].includes(group))
  return <><PageHeading eyebrow="INFRASTRUCTURE / NODES" title={uiText("节点管理")} description={uiText("查看 Grove 成员、当前面板的连接状态和邻居的近期观测。")}><button className="btn btn-primary" onClick={() => setHelp(true)}><Icon name="plus" size={16} />{uiText("添加节点")}</button></PageHeading>
    {memberNodes && <Tabs label={uiText("节点清单")} current={nodeScope} onChange={(scope) => { setNodeScope(scope); setFilter('all') }}
      items={[{ id: 'members', label: uiText("Grove 成员 {0}", memberNodes.length) }, { id: 'other', label: uiText("其他 Mesh 节点 {0}", otherNodes.length) }]} />}
    <div className="filter-toolbar"><label className="search-box"><Icon name="search" size={17} /><input placeholder={uiText("搜索节点名称、地址或 Node ID…")} aria-label={uiText("搜索节点")} value={query} onChange={(e) => setQuery(e.target.value)} /></label><div className="filter-pills"><button className={`pill ${filter === 'all' ? 'active' : ''}`} aria-pressed={filter === 'all'} onClick={() => setFilter('all')}>{uiText("全部")} {scopedNodes.length}</button>{filters.map((group) => <button className={`pill ${filter === group ? 'active' : ''}`} aria-pressed={filter === group} key={group} onClick={() => setFilter(group)}>{connectionLabels[group]} {connections[group]}</button>)}</div></div>
    {meshError && <Notice tone="amber" title={uiText("节点状态暂时无法更新")}>{meshError}</Notice>}
    <MemberDirectoryNotice />
    {!visible.length && (meshLoading || directoryLoading) ? <Loading /> : !visible.length ? <Panel><EmptyState icon="search" title={uiText("没有匹配的节点")}>{uiText("试试其他状态筛选、节点地址或 Node ID。")}</EmptyState></Panel> : <div className="node-grid">{visible.map((node) => {
      const path = pathLabel(node.activePath)
      const evidence = reachabilityLabel(node)
      return <a key={node.id} className="node-card" href={`#/nodes/${node.id}`}><div className="node-card-top"><span className="node-card-icon"><Icon name={nodeIcon(node)} size={25} /><NodeIndicator node={node} /></span><Icon name="arrow-up-right" className="node-card-menu" size={17} /></div>
        <div className="node-card-title"><strong>{node.name}</strong><small>{httpsPanelAddress(node.local ? location.origin : node.memberOrigin) ?? uiText("暂无面板地址")}</small></div><div className="tag-row"><Badge tone={node.local ? 'sage' : 'outline'}>{node.local ? uiText("当前节点") : node.memberOrigin !== undefined ? uiText("Grove 成员") : uiText("Mesh 成员")}</Badge>{path && <Badge tone="outline">{path}</Badge>}</div><div className="node-card-divider" /><div className="node-card-facts"><span><Icon name={node.local ? 'cpu' : 'network'} size={13} />{node.local ? local.data?.platform?.process_backend || uiText("本机执行") : node.status === 'online' && node.peer?.rtt_ms != null ? `${node.peer.rtt_ms.toFixed(1)} ms RTT` : uiText("暂无链路采样")}</span></div><div className="node-card-bottom"><NodeConnectionBadge node={node} /><span>{node.local ? preferences.grove : shortId(node.id)}</span></div>
        {evidence && <small className="node-reachability">{evidence}</small>}
      </a>
    })}</div>}
    <div className="bottom-note"><Icon name="shield-check" size={17} />{uiText("节点连接、服务导出与操作授权分别管理，加入网络不会自动获得写权限。")}</div>{help && <NodeHelp onClose={() => setHelp(false)} />}</>
}

export function TopologyPaths({ node }: { node: NodeView }) {
  const { networkNodes: listedNodes, directoryCurrent, meshCurrent, local, onUnauthorized } = useConsole()
  const [route, setRoute] = useState<{ path: string[]; business_session_selected?: boolean; connection_error?: { code: string; detail: string } }>()
  const [error, setError] = useState('')
  const [pending, setPending] = useState(false)
  const diagnostics = node.status !== 'unknown' ? node.peer?.route_diagnostics : undefined
  const observations = node.observations
  const idlePath = node.idlePath
  const names = new Map(listedNodes.map(({ id, name }) => [id, name]))

  async function probe() {
    setPending(true); setError(''); setRoute(undefined)
    try {
      const value = await api<NonNullable<typeof route>>(`/peers/${node.id}/route?probe=true`, { signal: AbortSignal.timeout(READ_TIMEOUT_MS) })
      if (reportedPath(local.data?.node_id, { node_id: node.id, status: 'online', path: value.path })) {
        setRoute(value)
        if (value.connection_error) setError(uiText("未建立 Mesh 会话 · {0}", meshPathError(value.connection_error.code, value.connection_error.detail)))
      } else setError(uiText("无法确认探测结果的起点和目标。"))
    }
    catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      else setError(failure instanceof ApiError ? meshPathError(failure.code, failure.message) : uiText("路径探测超时，请重试。"))
    }
    finally { setPending(false); refreshConsole() }
  }

  return <>
    <section className="topology-path" aria-label={uiText("当前路径")}>
      <div className="topology-path-head"><h4>{uiText("当前路径")}{node.activePath && ` · ${pathLabel(node.activePath)}`}</h4><NodeConnectionBadge node={node} /></div>
      <PathStatus node={node} names={names} />
      {node.activePath && diagnostics && <div className="route-comparison"><RouteSelectionStatus diagnostics={diagnostics} /></div>}
    </section>
    <NodeAddresses node={node} directoryCurrent={directoryCurrent} />
    {!node.activePath && idlePath && <section className="topology-path" aria-label={uiText("上次空闲关闭的路径")}>
      <h4>{uiText("上次空闲关闭的路径")}</h4>
      <RoutePath path={idlePath.path} names={names} />
      <p className="muted">{uiText("当前节点于")} {Math.floor(idlePath.age_seconds)} {uiText("秒前关闭此会话 · 记录还显示")} {Math.ceil(idlePath.remaining_seconds)} {uiText("秒")}</p>
    </section>}
    {observations.length > 0 && <section className="topology-path" aria-label={uiText("邻居的可达观测")}>
      <div className="topology-path-head"><h4>{uiText("邻居的可达观测")}</h4></div>
      <RouteObservations observations={observations} names={names} />
    </section>}
    {diagnostics?.candidate_sessions && <RouteDetails diagnostics={diagnostics} neighbor={node.peer?.neighbor_use} names={names} showSelection={!node.activePath} />}
    {node.peer?.enabled && <button className="btn btn-primary btn-full" disabled={pending || !meshCurrent || connectionGroup(node.status) === 'restricted'}
      onClick={() => void probe()}><Icon name="route" size={16} />{pending ? uiText("正在探测…") : uiText("探测路径")}</button>}
    {!node.peer && <a className="text-link" href={`#/nodes/${node.id}`}>{uiText("查看成员详情")}<Icon name="arrow-right" size={15} /></a>}
    {route && <section className="topology-path" aria-label={uiText("探测时的路径")}>
      <h4>{route.business_session_selected === true ? uiText("探测已验证的活动路径")
        : route.business_session_selected === false ? uiText("探测发现的候选路径") : uiText("探测时的路径")} · {pathLabel(route.path)}</h4>
      <RoutePath path={route.path} names={names} />
    </section>}
    {error && <p role="alert" className="error">{error}</p>}
  </>
}

export function TopologyPage({ target }: { target?: string }) {
  const { listedNodes: nodes, remoteNodes: peers, connections, meshCurrent, meshLoading, meshError,
    memberNodes, directoryCurrent, directoryLoading } = useConsole()
  const selected = target ? peers.find((node) => node.id === target) : peers[0]
  const diagnostics = selected?.peer?.route_diagnostics
  const backup = diagnostics?.comparison?.path ?? diagnostics?.best_alternative?.path
  const active = selected?.activePath
  const alternative = selected && active && backup && backup.join('/') !== active.join('/') ? reportedPath(active[0], {
    node_id: selected.id, status: selected.status, path: backup,
  }) : undefined
  return <>
    <PageHeading eyebrow="INFRASTRUCTURE / NETWORK" title={uiText("网络拓扑")} description={uiText("路径起点为 {0}。点击节点可查看路径，深绿实线标出所选目标的活动路径。", location.host)}>
      <button className="btn btn-secondary" onClick={refreshConsole}><Icon name="refresh" size={15} />{uiText("刷新状态")}</button>
    </PageHeading>
    <MemberDirectoryNotice />
    {meshError && <Notice tone="amber" title={uiText("节点状态暂时无法更新")}>{meshError}</Notice>}
    <Panel className="topology-panel" title={uiText("节点连接图")} action={meshCurrent &&
      <span className="topology-count">{directoryCurrent && memberNodes && uiText("Grove {0} 台 ·", memberNodes.length) + " "}
        {uiText("本机已连接")} {connections.connected} {uiText("台 ·")} {connections.idle} {uiText("按需连接 ·")} {connections.unreachable} {uiText("本机未连通")}
        {connections.pending > 0 && " " + uiText("· {0} 等待连接", connections.pending)}
        {connections.observed > 0 && " " + uiText("· {0} 邻居近期可达", connections.observed)}
        {connections.unconfigured > 0 && " " + uiText("· {0} 未配置互联", connections.unconfigured)}
        {connections.restricted > 0 && " " + uiText("· {0} 停用或隔离", connections.restricted)}
        {connections.unknown > 0 && " " + uiText("· {0} 状态未知", connections.unknown)}</span>}>
      <NetworkMap target={selected?.id} alternative={alternative} />
    </Panel>
    <div className="topology-tools">
      <Panel title={uiText("节点与本机连接")}>{nodes.length ? nodes.map((node) => <NodeMini key={node.id} item={node} />) : <Loading />}</Panel>
      <Panel title={uiText("节点路径")}>
        {peers.length > 0 && <label className="field-label">{uiText("目标节点")}
          <select className="input" value={selected?.id ?? ''} onChange={(e) => { location.hash = `#/topology/${encodeURIComponent(e.target.value)}` }}>
            {!selected && <option value="" disabled>{uiText("选择目标节点")}</option>}
            {peers.map((node) => <option key={node.id} value={node.id}>{node.name}</option>)}
          </select>
        </label>}
        {selected ? <TopologyPaths key={selected.id} node={selected} />
          : meshLoading || directoryLoading ? <Loading label={uiText("正在读取目标节点…")} />
          : target ? <EmptyState icon="route" title={uiText("当前面板暂无该目标的路径信息")} />
          : <EmptyState icon="route" title={uiText("等待第一个邻居")}>{uiText("连接远程节点后，就可以在这里探测路径。")}</EmptyState>}
      </Panel>
    </div>
  </>
}

export function AlertsPage() {
  const { alerts, local } = useConsole(); const [filter, setFilter] = useState('all')
  const visible = alerts.filter((alert) => filter === 'all' || alert.kind === filter)
  return <><PageHeading eyebrow="WORKSPACE / ATTENTION" title={uiText("告警中心")} description={uiText("把需要处理的节点、服务和连接状态放在一起，先处理最重要的事。")}><button className="btn btn-secondary" onClick={refreshConsole}><Icon name="refresh" size={15} />{uiText("重新检查")}</button></PageHeading>
    <div className="metrics-grid"><Metric label={uiText("需要关注")} value={local.data ? alerts.length : '—'} detail={uiText("根据当前观测状态整理")} icon="bell" /><Metric label={uiText("节点连接")} value={alerts.filter((a) => a.kind === 'node').length} detail={uiText("节点未连接或正在探测")} icon="network" /><Metric label={uiText("服务状态")} value={alerts.filter((a) => a.kind === 'service').length} detail={uiText("异常或观测已过期")} icon="layers" /><Metric label={uiText("本机资源")} value={alerts.filter((a) => a.kind === 'resource').length} detail={uiText("内存或磁盘使用率达到 {0}%", resourceWarningPercent)} icon="hard-drive" /></div>
    <Panel><div className="filter-pills">{[['all', uiText("全部")], ['node', uiText("节点")], ['service', uiText("服务")], ['resource', uiText("主机资源")], ['connection', uiText("连接")]].map(([id, title]) => <button className={`pill ${filter === id ? 'active' : ''}`} key={id} aria-pressed={filter === id} onClick={() => setFilter(id)}>{title}</button>)}</div>
      {!visible.length ? <EmptyState icon="check-circle" title={alerts.length ? uiText("这个分类暂无提醒") : uiText("当前暂无提醒")} />
        : <div className="attention-list">{visible.map((alert) => <a href={alert.href} key={alert.id} className="attention-row">
          <span className={`activity-ico ${alert.tone === 'red' ? 'warning' : 'amber'}`}><Icon name="alert-triangle" size={20} /></span>
          <div><strong>{alert.title}</strong><p>{alert.detail}</p>{alert.source && <p>
            {alert.source}{alert.checkedAt != null && " " + uiText("· 检查于 {0}", timestamp(alert.checkedAt))}
            {alert.validUntil !== undefined && " " + uiText("· 有效期至 {0}", timestamp(alert.validUntil))}
          </p>}</div><Icon name="arrow-up-right" size={17} />
        </a>)}</div>}
    </Panel><div className="bottom-note"><Icon name="info" size={16} />{uiText("提醒依据当前节点已有的观测更新。")}</div></>
}

export function AuditPage() {
  const { audit, onUnauthorized } = useConsole(); const [query, setQuery] = useState(''); const [category, setCategory] = useState('all')
  const visible = (audit.data || []).filter((entry) => `${entry.event} ${eventLabel(entry.event)} ${entry.actor} ${entry.target || ''}`.toLowerCase().includes(query.toLowerCase()) && (category === 'all' || entry.event.startsWith(category)))
  function download() {
    const url = URL.createObjectURL(new Blob([JSON.stringify(visible, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a'); link.href = url; link.download = `spearmint-audit-${new Date().toISOString().slice(0, 10)}.json`; link.click(); setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  return <><PageHeading eyebrow="SECURITY / AUDIT" title={uiText("安全审计")} description={uiText("回看每一次登录、配置变更和服务操作，找到事件的来龙去脉。")}><button className="btn btn-secondary" disabled={!visible.length} onClick={download}><Icon name="download" size={15} />{uiText("导出当前结果")}</button></PageHeading>
    <Panel><div className="filter-toolbar"><label className="search-box"><Icon name="search" size={17} /><input aria-label={uiText("搜索审计记录")} placeholder={uiText("搜索事件、账户或关联标识…")} value={query} onChange={(e) => setQuery(e.target.value)} /></label><select className="input filter-select" aria-label={uiText("事件类型")} value={category} onChange={(e) => setCategory(e.target.value)}><option value="all">{uiText("所有事件")}</option><option value="session.">{uiText("登录与会话")}</option><option value="operation.">{uiText("服务操作")}</option><option value="service.">{uiText("服务管理")}</option><option value="peer.">{uiText("节点互联")}</option><option value="security.">{uiText("安全策略")}</option></select></div>
      {audit.error && <Notice tone="amber">{audit.error}</Notice>}{!audit.data && !audit.error ? <Loading /> : visible.length ? <div className="table-wrap"><table className="data-table audit-table"><thead><tr><th>{uiText("事件")}</th><th>{uiText("操作者")}</th><th>{uiText("来源")}</th><th>{uiText("发生时间")}</th><th>{uiText("详情")}</th></tr></thead><tbody>{visible.map((entry) => <tr key={entry.id}><td><strong>{eventLabel(entry.event)}</strong><small className="table-secondary">{entry.event}</small></td><td>{entry.actor}</td><td><Badge tone={entry.source === 'local' ? 'sage' : 'outline'}>{entry.source === 'local' ? uiText("本机") : entry.source}</Badge></td><td className="time-cell muted">{timestamp(entry.recorded_at)}</td><td><details><summary>{uiText("查看")}</summary><div className="audit-extra">{entry.target && <CopyValue value={entry.target} />}{entry.reason && <p>{entry.reason}</p>}<small>{uiText("事件 #")}{entry.id}{entry.count && entry.count > 1 ? " " + uiText("· 汇总 {0} 次", entry.count) : ''}</small></div></details></td></tr>)}</tbody></table></div> : <EmptyState icon="file-text" title={uiText("没有匹配的审计事件")}>{uiText("尝试其他关键词或事件类型。")}</EmptyState>}
      <div className="table-footer">{uiText("显示最近 100 条记录中的")} {visible.length} {uiText("条。完整历史可从节点终端导出。")}</div></Panel>
    <PolicyEvidence onUnauthorized={onUnauthorized} /></>
}

export function SettingsPage({ onSave }: { onSave: (preferences: Preferences) => void }) {
  const { preferences, local, session, webBuild } = useConsole(); const [draft, setDraft] = useState(preferences); const [saved, setSaved] = useState(false); const [error, setError] = useState('')
  const build = local.error ? undefined : local.data?.build
  const buildPending = !local.data && !local.error
  const [display, setDisplay] = useState(currentLocale)
  function save() { try { onSave({ ...draft, grove: draft.grove.trim(), localName: draft.localName.trim() }); saveLocale(display); setSaved(true); setError('') } catch { setError(uiText("浏览器无法保存显示偏好，请检查存储设置。")) } }
  return <><div className="preferences-toolbar">
      <span><Icon name="monitor" size={16} />{uiText("界面设置只在当前浏览器生效。")}</span>
      <button className="btn btn-primary" onClick={save}><Icon name="check" size={16} />{uiText("保存显示偏好")}</button>
    </div>
    {saved && <Notice title={uiText("显示偏好已保存")}>{uiText("语言、术语和显示设置已更新。")}</Notice>}{error && <p className="error" role="alert">{error}</p>}
    <div className="columns-2"><Panel title={uiText("工作台与显示")}><DisplayOptions value={display} change={v => { setDisplay(v); setSaved(false) }} /><div className="form-grid"><label className="field-label">{uiText("Grove 显示名称")}<input className="input" maxLength={40} placeholder={uiText("我的 Grove")} value={draft.grove} onChange={(e) => { setDraft({ ...draft, grove: e.target.value }); setSaved(false) }} /></label><label className="field-label">{uiText("本机显示名称")}<input className="input" maxLength={40} placeholder={uiText("本机节点")} value={draft.localName} onChange={(e) => { setDraft({ ...draft, localName: e.target.value }); setSaved(false) }} /></label></div><div className="setting-row"><span>{uiText("紧凑列表密度")}</span><label className="switch"><input type="checkbox" aria-label={uiText("紧凑列表密度")} checked={draft.compact} onChange={(e) => { setDraft({ ...draft, compact: e.target.checked }); setSaved(false) }} /><span /></label></div><div className="setting-row"><span>{uiText("主题")}</span><strong>Spearmint Light</strong></div><p className="settings-note">{uiText("显示名称不会改变 Node ID 或节点授权。")}</p></Panel>
      <Panel title={uiText("当前节点")}><dl className="facts"><div><dt>{uiText("运行系统")}</dt><dd>{local.data?.platform?.os || uiText("读取中…")}</dd></div><div><dt>{uiText("架构")}</dt><dd>{local.data?.platform?.architecture || '—'}</dd></div><div><dt>{uiText("进程管理")}</dt><dd>{local.data?.platform?.process_backend || '—'}</dd></div><div><dt>{uiText("文件保护")}</dt><dd>{local.data?.platform?.file_security === 'windows-acl' ? 'Windows ACL' : local.data?.platform?.file_security === 'posix-owner-mode' ? uiText("POSIX 所有权与权限") : '—'}</dd></div><div><dt>{uiText("当前账户")}</dt><dd>{session.display_name || session.username}</dd></div>
        {!local.error && local.data?.node_id && <div><dt>Node ID</dt><dd><CopyValue value={local.data.node_id} short /></dd></div>}
        <div><dt>{uiText("面板后端版本")}</dt><dd>{build?.version || (buildPending ? uiText("读取中…") : uiText("未知"))}</dd></div>
        <div><dt>{uiText("运行方式")}</dt><dd>{build ? (build.runtime === 'native' ? uiText("原生部署包") : uiText("Python 环境")) : '—'}</dd></div>
        <div><dt>{uiText("后端构建提交")}</dt><dd>{build?.commit ? <CopyValue value={build.commit} short /> : '—'}</dd></div>
        <div><dt>{uiText("前端资源标识（脚本 / 样式）")}</dt><dd>{webBuild || uiText("未知")}</dd></div>
      </dl></Panel></div>
    <Panel title={uiText("备份与维护")}><p className="muted">{uiText("备份、恢复与节点信任配置在节点终端完成。更新或恢复之前，先保存当前状态并核对节点身份。")}</p><a href="#/access" className="text-link">{uiText("查看账户与安全")}<Icon name="arrow-right" size={15} /></a></Panel></>
}

export function SeedsPage({ progressOrigin, progressNodeId, sourceId, embedded = false }: { progressOrigin?: string; progressNodeId?: string; sourceId?: string; embedded?: boolean }) {
  if (progressOrigin) return <>
    {!embedded && <><a href="#/seeds" className="back-link"><Icon name="arrow-left" size={15} />{uiText("返回节点播种")}</a>
    <PageHeading eyebrow="SPEARMINT / SETUP" title={uiText("Mesh 接入状态")} description={uiText("查看新节点的成员身份、活动路径和服务目录。")} /></>}
    <Panel title={uiText("目标节点")}>
      {progressNodeId && <div>Node ID <CopyValue value={progressNodeId} short /></div>}
      <SeedConnectionProgress origin={progressOrigin} nodeId={progressNodeId} syncOnJoin />
    </Panel>
  </>
  return <>
    {!embedded && <PageHeading eyebrow="SPEARMINT / SETUP" title={uiText("节点播种")} description={uiText("选择发起节点，通过 SSH 安装 Spearmint 并加入当前 Grove。")} />}
    <SeedWizard sourceId={sourceId} follow={(origin, nodeId) => {
      location.hash = seedProgressHref(origin, nodeId)
      refreshConsole()
    }} />
  </>
}

const futurePages: Record<string, { title: string; eyebrow: string; icon: string; phrase: string; description: string; steps: [string, string][] }> = {
  pollen: { get title() { return uiText("移动节点") }, eyebrow: 'SPEARMINT / MOBILE', icon: 'wind', get phrase() { return uiText("无论走到哪里，都与你的 Grove 相连。") }, get description() { return uiText("面向休眠、漫游和网络切换的节点运行策略。") }, get steps(): [string, string][] { return [[uiText("轻装运行"), uiText("为笔记本和移动设备选择合适的运行策略。")], [uiText("自然离线"), uiText("区分休眠、失联和真正需要关注的故障。")], [uiText("再次连接"), uiText("恢复网络后重新核对身份、权限和状态。")]] } },
  federation: { get title() { return uiText("嫁接") }, eyebrow: 'SPEARMINT / NETWORK', icon: 'git-merge', get phrase() { return uiText("让不同的花园，有边界地连接。") }, get description() { return uiText("两个独立 Grove 之间，按明确范围建立互信与共享。") }, get steps(): [string, string][] { return [[uiText("独立身份"), uiText("保留各自的节点和策略信任边界。")], [uiText("最小共享"), uiText("只共享双方明确批准的服务和操作。")], [uiText("双向核验"), uiText("让连接、授权变更和撤销都可以追溯。")]] } },
}
export function FuturePage({ page }: { page: string }) {
  const content = futurePages[page]
  if (!content) return <Panel><EmptyState title={uiText("没有找到这个页面")} action={<a className="btn btn-primary" href="#/overview">{uiText("返回花园总览")}</a>} /></Panel>
  return <><PageHeading eyebrow={content.eyebrow} title={content.title} description={content.description}><Badge tone="purple">{uiText("未完成")}</Badge></PageHeading>
    <div className="hero-garden future-hero"><div className="hero-copy"><div className="hero-kicker"><Icon name={content.icon} size={16} />ROOM TO GROW</div><h2>{content.phrase}</h2><p>{uiText("这片空间为下一步生长预留。当前版本尚未开放此功能。")}</p><a href="#/nodes" className="btn btn-white">{uiText("查看当前节点")}<Icon name="arrow-right" size={15} /></a></div><GardenArt /></div>
    <div className="columns-3">{content.steps.map(([title, description], index) => <Panel key={title} className="planned-step"><span className="planned-number">0{index + 1}</span><h3>{title}</h3><p className="muted">{description}</p></Panel>)}</div>
    <Notice icon="info">{uiText("这里是后续能力的说明，未连接模拟节点，也不会改变当前节点策略。")}</Notice></>
}

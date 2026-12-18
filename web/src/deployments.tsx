import { uiText } from './i18n'
import { useConsole } from './console-data'
import { usePoll } from './api'
import { GroveUpdatePanel } from './grove-updates'
import { GroveRetirement } from './grove-retirement'
import { Badge, Icon, PageHeading, Panel, shortId } from './ui'
import { updateForMembers, updatePresentation, updateProgress, type GroveUpdate } from './grove-update-state'

type NodeVersion = { node_id: string; build: { version: string | null; commit?: string | null } }

function TargetVersion({ id }: { id: string }) {
  const { local, listedNodes, memberNodes, onUnauthorized, grove } = useConsole()
  const node = listedNodes.find(item => item.id === id)
  const isLocal = id === local.data?.node_id
  const version = usePoll<NodeVersion>(node && !isLocal ? `/grove/deployments/${id}` : null, onUnauthorized, 15_000)
  const status = usePoll<GroveUpdate>(grove.data?.realm ? '/grove/updates' : null, onUnauthorized, 4000, undefined, grove.data?.realm?.id)
  const batch = updateForMembers(status.data, (memberNodes ?? []).map(item => item.id))
  const build = isLocal ? local.data?.build : version.data?.node_id === id ? version.data.build : undefined
  const value = build?.commit && build.commit === batch?.release.commit ? batch.release.tag : build?.version ? `v${build.version}` : '—'
  const result = batch?.nodes[id]
  const source = result?.package_source_node
  const view = result && updatePresentation(updateProgress(result, batch.expires),
    source ? listedNodes.find(item => item.id === source)?.name ?? shortId(source) : undefined)
  return <Panel className="maintenance-node" title={<span className="maintenance-target-name"><Icon name="server" size={18} />{node?.name ?? uiText("目标节点")}</span>}
    action={<a className="text-link" href="#/maintenance">{uiText("前往群组更新")}<Icon name="arrow-right" size={14} /></a>}>
    <dl className="maintenance-node-facts"><div><dt>{uiText("当前版本")}</dt><dd>{value}</dd></div>
      <div><dt>{uiText("最近更新")}</dt><dd>{view ? <><span>{batch!.release.tag}</span><Badge tone={view.tone}>{view.label}</Badge></> : '—'}</dd></div></dl>
    {view?.detail && <p className="maintenance-feedback muted">{view.detail}</p>}
    {(isLocal ? local.error : version.error) && <p className="maintenance-feedback muted">{uiText("版本暂时无法刷新，连接恢复后自动重试。")}</p>}
  </Panel>
}

export function DeploymentsPage({ targetId }: { targetId?: string }) {
  const { grove } = useConsole()
  return <div className="maintenance-page">
    {targetId && <a className="back-link" href="#/maintenance"><Icon name="arrow-left" size={15} />{uiText("返回平台维护")}</a>}
    <PageHeading eyebrow="MANAGEMENT / PLATFORM" title={targetId ? uiText("节点版本与更新") : uiText("平台维护")}
      description={targetId ? uiText("查看此节点的版本和最近更新结果。") : uiText("更新 Spearmint，查看节点更新结果。")} />
    {targetId ? <TargetVersion key={`${grove.data?.realm?.id}/${targetId}`} id={targetId} /> : <GroveUpdatePanel key={grove.data?.realm?.id ?? 'unconfigured'} />}
    {!targetId && <GroveRetirement key={'retire-' + grove.data?.realm?.id} />}
  </div>
}

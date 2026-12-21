import { uiText } from './i18n'
import { useEffect, useState } from 'react'
import { useConsole, refreshConsole, graftGroups, type GraftLink } from './console-data'
import { Badge, Icon, Modal, Notice, PageHeading, Panel } from './ui'
import { errorText, post } from './graft'
import { Code } from './graft-pairing'

type GraftResult = { id: string; code?: string; unsynced?: number }
type Preview = { name: string; node: string; realm: string; reply_to: string; host: string | null; port: number }

function AccessPoints({ link, close, saved }: {
  link: GraftLink; close: () => void; saved: (result: GraftResult) => void
}) {
  const { session, memberNodes, networkNodes, local } = useConsole()
  const [initial] = useState(link)
  const [selected, select] = useState(initial.access_points)
  const [saving, save] = useState(false)
  const [error, warn] = useState('')
  const names = new Map(networkNodes.map(n => [n.id, n.name]))
  const members = new Map(memberNodes?.map(n => [n.id, n]))
  const options = [...new Set([initial.origin, ...initial.access_points, ...members.keys()])]
  const changed = selected.length !== initial.access_points.length || selected.some(id => !initial.access_points.includes(id))
  const stale = link.access_version !== initial.access_version
  const routes = link.paths.filter(p => p.online)
  const redundant = routes.some(p => routes.some(q => p.gateway !== q.gateway && p.remote !== q.remote))
  const label = (id: string) => members.get(id)?.name || names.get(id) || id.slice(-8)
  async function submit() {
    if (saving || stale || !changed) return
    save(true); warn('')
    try {
      const result = await post<GraftResult>(session, '/grove/grafts', { action: 'access', id: initial.id,
        version: initial.access_version, nodes: selected.filter(n => n !== initial.origin) })
      saved(result)
    } catch (e) { warn(errorText(e)); save(false) }
  }
  return <Modal title={uiText("接入点") + ' · ' + link.name} onClose={() => { if (!saving) close() }}>
    <div className="stack graft-access">
      <div className="graft-access-heading">
        <strong>{uiText("本组接入点")}</strong><small>{selected.length} / 4</small>
      </div>
      <div className="graft-access-options">
        {options.map(id => {
          const fixed = id === initial.origin
          const checked = selected.includes(id)
          const online = id === local.data?.node_id || members.get(id)?.status === 'online'
          return <label key={id} className={checked ? 'chosen' : ''}>
            <input type="checkbox" checked={checked} disabled={saving || fixed || (!checked && (selected.length >= 4 || !online))}
              onChange={() => select(checked ? selected.filter(n => n !== id) : [...selected, id])} />
            <span>{label(id)}</span>
            <small>{fixed ? uiText("配对节点") : online ? uiText("在线") : uiText("离线")}</small>
          </label>
        })}
      </div>
      <small>{uiText("双方分别选择本组接入点。更改名单时，配对节点和新增节点需要在线。")}</small>
      <div className="graft-access-heading"><strong>{uiText("连接线路")}</strong>
        <Badge tone={redundant ? 'green' : 'amber'}>{redundant ? uiText("可自动切换") : uiText("仍有单点风险")}</Badge>
      </div>
      <div className="graft-access-paths">
        {link.paths.map(p => <div key={p.gateway + p.remote}>
          <span>{label(p.gateway)}</span><span aria-hidden>↔</span><span>{label(p.remote)}</span>
          <Badge tone={p.online ? 'green' : 'neutral'}>{!p.dialable ? uiText("缺少公网入口") : !p.online ? uiText("未连通")
            : p.gateway === link.gateway && p.remote === link.remote ? uiText("当前使用") : uiText("可用备线")}</Badge>
        </div>)}
      </div>
      {!redundant && <small>{uiText("建议双方各选至少两个接入点，确保有两条不共用节点的可用线路。")}</small>}
      {(stale || error) && <Notice tone="amber">{stale ? uiText("名单已更新，请重新打开接入点。") : error}</Notice>}
      <div className="graft-access-actions">
        <button type="button" className="btn btn-secondary" disabled={saving} onClick={close}>{uiText("取消")}</button>
        <button type="button" className="btn btn-primary" disabled={!link.enabled || saving || stale || !changed}
          onClick={submit}>{saving ? uiText("正在同步…") : uiText("保存接入点")}</button>
      </div>
    </div>
  </Modal>
}

export function Federation() {
  const { session, grafts, listedNodes, networkNodes, local, localName, grove } = useConsole()
  const [step, setStep] = useState<'invite' | 'paste' | 'answer'>()
  const [output, setOutput] = useState('')
  const [input, setInput] = useState('')
  const [preview, setPreview] = useState<Preview>()
  const [busy, setBusy] = useState(false)
  const [error, warn] = useState('')
  const [message, tell] = useState('')
  const [editing, edit] = useState('')
  const [removing, remove] = useState('')
  const [removed, hide] = useState<string[]>([])
  const [pending, mark] = useState<Record<string, boolean>>({})
  const links = (grafts.data || []).filter(link => !removed.includes(link.id))
  const current = links.find(link => link.id === editing)
  const target = links.find(link => link.id === removing)
  const gatewayName = (link: GraftLink) => listedNodes.find(n => n.id === link.gateway)?.name || link.gateway.slice(-8)
  const endpoint = '/grove/grafts'
  function reset() {
    setStep(undefined); setOutput(''); setInput(''); setPreview(undefined); warn('')
  }
  useEffect(() => { reset(); mark({}); tell(''); edit(''); remove(''); hide([]) }, [grove.data?.realm?.id])
  useEffect(() => {
    if (grafts.data) mark(before => Object.fromEntries(Object.entries(before).filter(([id, enabled]) =>
      grafts.data?.find(link => link.id === id)?.enabled !== enabled)))
  }, [grafts.data])
  async function send(action: string, link?: GraftLink) {
    if (busy) return
    setBusy(true); warn(''); tell('')
    try {
      const code = input.trim()
      if (action === 'inspect') {
        setPreview(await post<Preview>(session, endpoint, { action, code }))
        return
      }
      const result = await post<GraftResult>(session, endpoint, action === 'remove'
        ? { action, id: link?.id } : { action, code, id: link?.id, enabled: !link?.enabled })
      reset()
      if (action === 'remove' && link) {
        hide(before => [...before, link.id])
        remove('')
        tell(result.unsynced ? uiText("已移除，另有 {0} 台本组节点待同步。", result.unsynced) : uiText("已从本组移除这条连接。"))
        refreshConsole()
        return
      }
      if (result.code) {
        setOutput(result.code)
        setStep(action === 'invite' ? 'invite' : 'answer')
      }
      if (link && action === 'switch') mark(before => ({ ...before, [link.id]: !link.enabled }))
      if (result.unsynced) tell(result.unsynced + " " + uiText("台本组节点暂未同步。上线或升级后，可在桥接节点点「重新同步」。"))
      else if (action === 'confirm') tell(uiText("已配对，正在建立加密连接。"))
      else if (action === 'sync') tell(uiText("本 Grove 已同步。"))
      refreshConsole()
    } catch (e) { warn(errorText(e)) }
    finally { setBusy(false) }
  }
  return <div className="stack graft-workspace">
    <PageHeading eyebrow="SPEARMINT / NETWORK" title={uiText("嫁接")} description={uiText("在同一张拓扑图中管理多个 Grove 的节点和服务。")}>
      {session.grove && <><button className="btn btn-secondary" onClick={() => { reset(); setStep('paste') }}>{uiText("输入嫁接码")}</button>
        <button className="btn btn-primary" disabled={busy} onClick={() => send('invite')}>{uiText("发起嫁接")}</button></>}
    </PageHeading>
    {!session.grove ? <Notice tone="amber">{uiText("请使用 Grove 管理员账号登录。")}</Notice> : <>
      {grafts.error && <Notice tone="amber">{grafts.error}</Notice>}
      {!step && !target && error && <Notice tone="amber">{error}</Notice>}
      {message && <Notice>{message}</Notice>}
      <Panel title={uiText("我的嫁接")} action={<a className="text-link" href="#/nodes">{uiText("打开拓扑 ↗")}</a>}>
        {links.map(link => {
          const on = pending[link.id] ?? link.enabled
          const here = link.origin === local.data?.node_id
          const bridge = gatewayName(link)
          const groups = on ? graftGroups(networkNodes.map(n => n.peer).filter(p => p?.graft?.id === link.id)) : []
          const direct = groups.find(g => g.realm === link.realm)
          const downstream = groups.filter(g => g.realm !== link.realm)
          return <div className="graft-row" key={link.id}>
            <div className="graft-partner"><i style={{ background: direct ? 'hsl(' + direct.hue + ' 60% 48%)' : 'var(--edge)' }} />
              <div><strong>{link.name}</strong><small>{uiText("经")} {bridge}{!link.management && " " + uiText("· 旧配对仅支持服务控制")}</small>
                {downstream.map(g => <small className="graft-branch" key={g.realm}>
                  <i style={{ background: 'hsl(' + g.hue + ' 60% 48%)' }} />{uiText("第 {0} 层", g.depth)} · {g.name} · {g.count} {uiText("台")}
                </small>)}
              </div>
            </div>
            <div className="graft-health">
              <Badge tone={on ? link.online ? 'green' : 'amber' : 'neutral'}>{!on ? uiText("已切断") : link.online ? uiText("已连通") : uiText("等待连接")}</Badge>
              <small>{!on ? uiText("已停用此路径") : link.online ? uiText("经此连接管理") + " " + link.nodes.length + " " + uiText("台节点") :
                link.reason === 'DENIED' ? uiText("请在桥接节点重新同步") : uiText("等待对方开启或 Mesh 恢复")}</small>
            </div>
            <div className="graft-access-actions">
            {link.management && link.access_points && <button type="button" className="btn btn-secondary btn-small"
              disabled={busy || !on} onClick={() => { warn(''); tell(''); edit(link.id) }}>
              {uiText("接入点")} · {uiText("已连通 {0} 条线路", link.paths.filter(p => p.online).length)}
            </button>}
            {here && <button type="button" className="btn btn-secondary btn-small" disabled={busy || !on} onClick={() => send('sync', link)}>
              <Icon name="refresh" size={14} />{uiText("重新同步")}
            </button>}
            <button type="button" className="btn btn-small graft-remove" disabled={busy || link.id in pending}
              aria-label={uiText("移除与 {0} 的连接", link.name)}
              onClick={() => { warn(''); tell(''); remove(link.id) }}>
              <Icon name="trash" size={15} />{uiText("移除")}
            </button>
            </div>
            <button role="switch" type="button" className="graft-switch" aria-checked={on}
              disabled={busy} aria-label={on ? uiText("断开与 {0} 的连接", link.name) : uiText("恢复与 {0} 的连接", link.name)}
              title={on ? uiText("切断互访") : uiText("恢复互访")} onClick={() => send('switch', link)}><span /></button>
          </div>
        })}
        {!links.length && <div className="graft-welcome">
          <strong>{grafts.data ? uiText("还没有嫁接其他 Grove") : uiText("正在读取嫁接状态…")}</strong>
          <p>{uiText("在一侧生成邀请码，另一侧接受后把回执交回发起方。至少一侧需要可从对端访问的公网 Mesh 端口。")}</p>
        </div>}
        <p className="graft-policy">{uiText("关闭开关会结束经此连接建立的终端和文件会话，已部署服务继续运行。其他嫁接路径仍可用。")}</p>
        {links.some(link => !link.management) && <p className="graft-policy">{uiText("旧配对保留原有权限。要启用节点管理，请双方切断旧连接并重新配对。")}</p>}
      </Panel>
      <div className="graft-boundary">
        <div><strong>{uiText("共同管理")}</strong>{uiText("节点资料与资源、终端与文件、服务管理、部署与克隆、跨组编排")}</div>
        <div><strong>{uiText("各自管理")}</strong>{uiText("账号与成员、投票、群组更新、嫁接关系、分裂、退役与凋萎")}</div>
      </div>
      <a className="text-link" href="#/governance/merge">{uiText("合并集群")}</a>
    </>}
    {target && <Modal title={uiText("移除嫁接关系")} onClose={() => { if (!busy) { remove(''); warn('') } }}>
      <div className="stack graft-removal">
        <div className="graft-peer-check">
          <div className="graft-access-heading"><strong>{target.name}</strong>
            <Badge tone={target.enabled ? target.online ? 'green' : 'amber' : 'neutral'}>
              {!target.enabled ? uiText("已切断") : target.online ? uiText("已连通") : uiText("等待连接")}
            </Badge>
          </div>
          <small>{uiText("经")} {gatewayName(target)}{!target.management && " " + uiText("· 旧配对仅支持服务控制")}</small>
        </div>
        <p>{uiText("本组将删除这条连接和全部接入点。对方保留自己的记录，恢复连接需要重新配对。")}</p>
        {target.enabled && <Notice tone="amber">{uiText("经此连接建立的管理会话会断开，已部署的服务继续运行。")}</Notice>}
        {error && <Notice tone="amber">{error}</Notice>}
        <div className="graft-access-actions">
          <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => { remove(''); warn('') }}>{uiText("取消")}</button>
          <button type="button" className="btn btn-danger" disabled={busy} onClick={() => send('remove', target)}>
            {busy ? uiText("正在移除…") : uiText("确认移除")}
          </button>
        </div>
      </div>
    </Modal>}
    {current && <AccessPoints link={current} close={() => edit('')} saved={result => {
      edit(''); refreshConsole()
      tell(result.unsynced ? result.unsynced + " " + uiText("台本组节点暂未同步。上线或升级后，可在桥接节点点「重新同步」。")
        : uiText("已保存接入点，正在核对线路。"))
    }} />}
    {step && <Modal title={step === 'answer' ? uiText("把回执交给发起方") : step === 'invite' ? uiText("发起嫁接") : uiText("输入嫁接码")} onClose={reset}>
      <div className="stack graft-pair">
        <Notice tone="amber">{uiText("配对后，双方及经多层嫁接连通的 Grove 管理员均可使用节点终端、读写文件和部署程序。请只与可信的 Grove 嫁接。")}</Notice>
        {output && <><p>{step === 'answer' ? uiText("请对方在原面板输入这份回执并确认。") : uiText("请对方在「嫁接」中输入邀请码，接受后将回执粘贴到下方。")} {uiText("10 分钟内有效。")}</p>
          <Code label={step === 'answer' ? uiText("回执") : uiText("邀请码")} value={output} /></>}
        {step !== 'answer' && <>
          <textarea className="input" rows={3} aria-label={uiText("嫁接码")} value={input} placeholder={output ? uiText("粘贴对方的回执") : uiText("粘贴邀请码或回执")}
            onChange={e => { setInput(e.target.value); setPreview(undefined) }} />
          {preview && <><div className="graft-peer-check"><strong>{localName} ↔ {preview.name}</strong>
            <small>{uiText("对方桥接节点 ·")} {preview.node.slice(-12)} · {preview.host ? preview.host + ':' + preview.port : uiText("由对方拨入")}</small></div>
            <Notice tone="amber">{uiText("请核对对方节点标识。各 Grove 独立管理账号、投票和成员。")}</Notice></>}
          {error && <Notice tone="amber">{error}</Notice>}
          <button className="btn btn-primary" disabled={busy || !input.trim()}
            onClick={() => send(!preview ? 'inspect' : preview.reply_to ? 'confirm' : 'accept')}>
            {!preview ? uiText("核对对方信息") : preview.reply_to ? uiText("确认嫁接") : uiText("接受并生成回执")}
          </button>
        </>}
      </div>
    </Modal>}
  </div>
}

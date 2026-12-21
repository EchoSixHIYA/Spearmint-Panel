import { uiText } from './i18n'
import { useEffect, useState } from 'react'
import { useConsole, refreshConsole, graftGroups, type GraftLink } from './console-data'
import { Badge, Icon, Modal, Notice, PageHeading, Panel } from './ui'
import { errorText, post } from './graft'
import { Code } from './graft-pairing'

type GraftResult = { id: string; code?: string; unsynced?: number }
type Preview = { name: string; node: string; realm: string; reply_to: string; host: string | null; port: number }

export function Federation() {
  const { session, grafts, listedNodes, networkNodes, local, localName, grove } = useConsole()
  const [step, setStep] = useState<'invite' | 'paste' | 'answer'>()
  const [output, setOutput] = useState('')
  const [input, setInput] = useState('')
  const [preview, setPreview] = useState<Preview>()
  const [busy, setBusy] = useState(false)
  const [error, warn] = useState('')
  const [message, tell] = useState('')
  const [pending, mark] = useState<Record<string, boolean>>({})
  const links = grafts.data || []
  const endpoint = '/grove/grafts'
  function reset() {
    setStep(undefined); setOutput(''); setInput(''); setPreview(undefined); warn('')
  }
  useEffect(() => { reset(); mark({}); tell('') }, [grove.data?.realm?.id])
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
      const result = await post<GraftResult>(session, endpoint, { action, code, id: link?.id, enabled: !link?.enabled })
      reset()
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
      {!step && error && <Notice tone="amber">{error}</Notice>}
      {message && <Notice>{message}</Notice>}
      <Panel title={uiText("我的嫁接")} action={<a className="text-link" href="#/nodes">{uiText("打开拓扑 ↗")}</a>}>
        {links.map(link => {
          const on = pending[link.id] ?? link.enabled
          const here = link.gateway === local.data?.node_id
          const bridge = listedNodes.find(n => n.id === link.gateway)?.name || link.gateway.slice(-8)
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
            {here ? <button type="button" className="btn btn-secondary btn-small" disabled={busy || !on} onClick={() => send('sync', link)}>
              <Icon name="refresh" size={14} />{uiText("重新同步")}
            </button>
              : <small>{uiText("桥接节点 ·")} {bridge}</small>}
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

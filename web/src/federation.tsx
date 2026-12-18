import { uiText } from './i18n'
import { useEffect, useRef, useState } from 'react'
import { useConsole, refreshConsole, graftGroups, type GraftLink } from './console-data'
import { Badge, Modal, Notice, PageHeading, Panel, StateBadge } from './ui'
import { timestamp } from './api'
import { errorText, Graft, post, type Endpoint, type Offer, type Shared } from './graft'

import { Code, GraftPairing, type Connection } from './graft-pairing'
import type { GraftChannel } from './graft-channel'

function Transfer() {
  const { session, services, localName, local: node, grove } = useConsole()
  const realmId = grove.data?.realm?.id
  const nodeId = node.data?.node_id
  const [link, connect] = useState<Graft>()
  const [other, identify] = useState<Endpoint>()
  const [shared, select] = useState<string[]>([])
  const [rows, display] = useState<Shared[]>([])
  const [message, tell] = useState('')
  const [offer, show] = useState<Offer>()
  const [outgoing, setOutgoing] = useState<string>()
  const [sending, sendingTo] = useState<string>()
  const [name, rename] = useState('')
  const [busy, setBusy] = useState(false)
  const [attempt, next] = useState(0)
  const channel = useRef<GraftChannel | undefined>(undefined)
  const accepting = useRef(false)
  const active = useRef<Graft | undefined>(undefined)
  const peer = useRef<Endpoint | undefined>(undefined)
  const current = useRef(services)
  current.current = services
  const local = services.data || []

  function record(origin: string, action: string, ids: string[] = []) {
    const remote = peer.current && { node: peer.current.node, realm: peer.current.realm }
    return post<Endpoint>(session, '/grove/federation', { origin, action, services: ids, remote })
  }
  function disconnect(text = uiText("连接已结束。")) {
    channel.current?.close()
    channel.current = undefined
    if (active.current) {
      const conn = active.current
      conn.close()
      void record(conn.origin, 'close').catch(() => {})
    }
    active.current = undefined; peer.current = undefined
    next(i => i + 1)
    accepting.current = false
    connect(undefined); identify(undefined); select([]); display([]); show(undefined)
    sendingTo(undefined); setOutgoing(undefined); setBusy(false); tell(text)
  }
  useEffect(() => () => {
    channel.current?.close()
    channel.current = undefined
    active.current?.close()
  }, [])
  async function attach({ channel: transport, port, remote }: Connection) {
    channel.current = transport
    peer.current = { name: remote.name, node: remote.node, realm: remote.realm }
    const origin = remote.origin
    let me: Endpoint
    try { me = await record(origin, 'accept') }
    catch (err) { if (channel.current === transport) disconnect(errorText(err)); return }
    if (channel.current !== transport) return
    if (me.realm !== realmId || me.node !== nodeId) { disconnect(uiText("本机身份已变化，请重新连接。")); return }
    const conn = new Graft(port, origin, session)
    active.current = conn
    connect(conn); setBusy(false); tell('')
    let helloReceived = false
    port.onmessage = event => {
      if (active.current !== conn) return
      const data = event.data
      if (!data || data.close) { disconnect(uiText("对方已断开连接。")); return }
      if (data.hello && !helloReceived) {
        const hello = data.hello
        if (hello.name !== remote.name || hello.realm !== remote.realm || hello.node !== remote.node) {
          disconnect(uiText("请连接另一个独立的 Grove。")); return
        }
        helloReceived = true; identify(peer.current)
      }
      if (!helloReceived || !peer.current) return
      conn.last = Date.now()
      if (Array.isArray(data.rows)) display(data.rows.slice(0, 64).filter((row: Shared) =>
        row && typeof row.name === 'string' && typeof row.state === 'string' && typeof row.id === 'string'
        && (row.at === null || typeof row.at === 'number')))
      if (data.offer && !accepting.current && data.offer.clone?.node === peer.current.node &&
          typeof data.offer.name === 'string' && typeof data.offer.command === 'string' && typeof data.offer.clone.platform === 'string') {
        accepting.current = true; show(data.offer); rename(data.offer.name)
      }
      if (data.finish) { setOutgoing(undefined); tell(uiText("本次传输已结束。源服务保持原状。")) }
      void conn.transferMessage(data)
    }
    port.postMessage({ hello: me })
  }
  useEffect(() => {
    if (!link || other) return
    const timer = setTimeout(() => disconnect(uiText("未能核对对方身份，请重新连接。")), 15000)
    return () => clearTimeout(timer)
  }, [link, other])
  useEffect(() => {
    if (!link || !other) return
    function send() {
      if (!link || link.signal.aborted) return
      if (Date.now() - link.last > 90000) { disconnect(uiText("对方已离开。")); return }
      const snapshot = current.current
      const rows = (snapshot.data || []).filter(s => shared.includes(s.id)).map(s => ({ id: s.id, name: s.name,
        state: snapshot.error || s.observation.stale ? 'unknown' : s.observation.status, at: s.observation.checked_at }))
      link.port.postMessage({ rows })
    }
    send()
    const timer = setInterval(send, 5000)
    return () => clearInterval(timer)
  }, [link, other, shared])
  async function change(ids: string[]) {
    if (!link || busy) return
    setBusy(true)
    try {
      await record(link.origin, 'share', ids)
      if (!link.signal.aborted) select(ids)
    } catch (err) { disconnect(errorText(err)) }
    finally { setBusy(false) }
  }
  async function transfer() {
    if (!link || !sending) return
    setBusy(true); tell(uiText("正在准备迁移清单…"))
    try { await link.offer(sending); setOutgoing(sending); tell(uiText("等待接收方核对并部署。")) }
    catch (err) { tell(errorText(err)) }
    finally { setBusy(false); sendingTo(undefined) }
  }
  async function receive() {
    if (!offer || !link) return
    setBusy(true); show(undefined); tell(uiText("正在检查接收节点…"))
    try { await link.receive(offer, name.trim(), tell) }
    catch (err) { tell(errorText(err)) }
    finally { setBusy(false); accepting.current = false }
  }
  function decline() {
    link?.port.postMessage({ finish: true, job: offer?.job })
    show(undefined); accepting.current = false
  }
  return <>
    <p className="muted">{uiText("仅本次共享选定服务。关闭页面后传输结束，已建立的嫁接不受影响。")}</p>
    {!session.grove ? <Notice tone="amber">{uiText("请使用 Grove 管理员账号登录。")}</Notice> :
      !link ? (realmId && nodeId ? <GraftPairing key={realmId + nodeId + attempt} me={{ realm: realmId, node: nodeId, session }}
        connected={attach} ended={disconnect}/> : <Notice>{uiText("正在读取本机 Grove 身份…")}</Notice>) : <div className="stack">
        <div className="vote-intro"><span><Badge tone="green">{other ? uiText("已连接") : uiText("正在核对")}</Badge> {localName} ↔ {other?.name} · {link.origin}</span>
          <button className="btn btn-secondary" onClick={() => disconnect()}>{uiText("断开连接")}</button></div>
        {other && <div className="columns-2">
          <Panel title={uiText("本机服务")} action={<button className="text-link" disabled={busy || !shared.length} onClick={() => change([])}>{uiText("停止全部共享")}</button>}>
            <div className="stack">{local.map(s => <div className="vote-intro" key={s.id}>
              <label><input type="checkbox" disabled={busy || !!outgoing} checked={shared.includes(s.id)}
                onChange={e => change(e.target.checked ? [...shared, s.id] : shared.filter(id => id !== s.id))}/> {s.name}</label>
              {shared.includes(s.id) && <button className="btn btn-secondary btn-small" disabled={!!outgoing || busy}
                onClick={() => sendingTo(s.id)}>{uiText("迁移副本")}</button>}
            </div>)}
            {!local.length && <span className="muted">{uiText("本机没有已登记服务。")}</span>}
            <small className="muted">{uiText("勾选只共享名称、状态和检查时间。迁移另需双方确认。")}</small></div>
          </Panel>
          <Panel title={uiText("对方共享")}>{rows.length ? rows.map(r => <div className="vote-intro" key={r.id}>
            <span>{r.name} · {timestamp(r.at)}</span><StateBadge state={r.state} /></div>) : <span className="muted">{uiText("对方尚未共享服务。")}</span>}</Panel>
        </div>}
      </div>}
    {message && <Notice>{message}</Notice>}
    {sending && <Modal title={uiText("确认发送服务副本")} onClose={() => { if (!busy) sendingTo(undefined) }}>
      <div className="stack"><strong>{local.find(s => s.id === sending)?.name} → {link?.origin}</strong>
        <Notice tone="amber">{uiText("将发送启动命令、程序包和配置，可能包含密钥。请确认接收方可信。数据库、外部卷和运行数据需单独迁移。")}</Notice>
        <button className="btn btn-primary" disabled={busy} onClick={transfer}>{busy ? uiText("准备中…") : uiText("发送到对方")}</button></div>
    </Modal>}
    {offer && <Modal title={uiText("核对迁入服务")} onClose={decline}>
      <div className="stack"><strong>{link?.origin} · {offer.clone.platform}</strong>
        <label className="field-label">{uiText("本机服务名称")}<input className="input" value={name} onChange={e => rename(e.target.value)} /></label>
        <div>{uiText("启动命令")}</div><pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{offer.command}</pre>
        <details><summary>{uiText("准备命令、就绪检查与配置")}</summary><pre style={{whiteSpace:'pre-wrap'}}>{JSON.stringify(offer.options, null, 2)}</pre></details>
        <Notice tone="amber">{uiText("仅接收信任的代码。确认后将在本机执行准备和启动命令，源服务继续运行。")}</Notice>
        <div className="vote-actions"><button className="btn btn-secondary" onClick={decline}>{uiText("拒绝")}</button>
          <button className="btn btn-primary" disabled={busy || !name.trim()} onClick={receive}>{uiText("接收并部署")}</button></div>
      </div>
    </Modal>}
  </>
}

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
  const [transfer, setTransfer] = useState(false)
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
            {here ? <button className="text-link" disabled={busy || !on} onClick={() => send('sync', link)}>{uiText("重新同步")}</button>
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
      <details onToggle={e => setTransfer(e.currentTarget.open)}><summary>{uiText("单次传输")}</summary>{transfer && <Transfer />}</details>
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

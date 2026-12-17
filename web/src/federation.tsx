import { useEffect, useRef, useState } from 'react'
import { useConsole } from './console-data'
import { Badge, Modal, Notice, PageHeading, Panel, StateBadge } from './ui'
import { timestamp } from './api'
import { Merge } from './grove-merge'
import { errorText, Graft, post, type Endpoint, type Offer, type Shared } from './graft'

import { GraftPairing, type Connection } from './graft-pairing'
import type { GraftChannel } from './graft-channel'

export function Federation() {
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
  function disconnect(text = '连接已结束。') {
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
    if (me.realm !== realmId || me.node !== nodeId) { disconnect('本机身份已变化，请重新连接。'); return }
    const conn = new Graft(port, origin, session)
    active.current = conn
    connect(conn); setBusy(false); tell('')
    let helloReceived = false
    port.onmessage = event => {
      if (active.current !== conn) return
      const data = event.data
      if (!data || data.close) { disconnect('对方已断开连接。'); return }
      if (data.hello && !helloReceived) {
        const hello = data.hello
        if (hello.name !== remote.name || hello.realm !== remote.realm || hello.node !== remote.node) {
          disconnect('请连接另一个独立的 Grove。'); return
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
      if (data.finish) { setOutgoing(undefined); tell('本次传输已结束。源服务保持原状。') }
      void conn.transferMessage(data)
    }
    port.postMessage({ hello: me })
  }
  useEffect(() => {
    if (!link || other) return
    const timer = setTimeout(() => disconnect('未能核对对方身份，请重新连接。'), 15000)
    return () => clearTimeout(timer)
  }, [link, other])
  useEffect(() => {
    if (!link || !other) return
    function send() {
      if (!link || link.signal.aborted) return
      if (Date.now() - link.last > 90000) { disconnect('对方已离开。'); return }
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
    setBusy(true); tell('正在准备迁移清单…')
    try { await link.offer(sending); setOutgoing(sending); tell('等待接收方核对并部署。') }
    catch (err) { tell(errorText(err)) }
    finally { setBusy(false); sendingTo(undefined) }
  }
  async function receive() {
    if (!offer || !link) return
    setBusy(true); show(undefined); tell('正在检查接收节点…')
    try { await link.receive(offer, name.trim(), tell) }
    catch (err) { tell(errorText(err)) }
    finally { setBusy(false); accepting.current = false }
  }
  function decline() {
    link?.port.postMessage({ finish: true, job: offer?.job })
    show(undefined); accepting.current = false
  }
  return <>
    <PageHeading eyebrow="GROVE / GRAFT" title="跨 Grove 连接" description="使用两个已登录的面板共享服务状态，或将服务复制到另一个 Grove。"/>
    {!session.grove ? <Notice tone="amber">请使用 Grove 管理员账号登录。</Notice> :
      !link ? (realmId && nodeId ? <GraftPairing key={realmId + nodeId + attempt} me={{ realm: realmId, node: nodeId, session }}
        connected={attach} ended={disconnect}/> : <Notice>正在读取本机 Grove 身份…</Notice>) : <div className="stack">
        <div className="vote-intro"><span><Badge tone="green">{other ? '已连接' : '正在核对'}</Badge> {localName} ↔ {other?.name} · {link.origin}</span>
          <button className="btn btn-secondary" onClick={() => disconnect()}>断开连接</button></div>
        {other && <div className="columns-2">
          <Panel title="本机服务" action={<button className="text-link" disabled={busy || !shared.length} onClick={() => change([])}>停止全部共享</button>}>
            <div className="stack">{local.map(s => <div className="vote-intro" key={s.id}>
              <label><input type="checkbox" disabled={busy || !!outgoing} checked={shared.includes(s.id)}
                onChange={e => change(e.target.checked ? [...shared, s.id] : shared.filter(id => id !== s.id))}/> {s.name}</label>
              {shared.includes(s.id) && <button className="btn btn-secondary btn-small" disabled={!!outgoing || busy}
                onClick={() => sendingTo(s.id)}>迁移副本</button>}
            </div>)}
            {!local.length && <span className="muted">本机没有已登记服务。</span>}
            <small className="muted">勾选只共享名称、状态和检查时间。迁移另需双方确认。</small></div>
          </Panel>
          <Panel title="对方共享">{rows.length ? rows.map(r => <div className="vote-intro" key={r.id}>
            <span>{r.name} · {timestamp(r.at)}</span><StateBadge state={r.state} /></div>) : <span className="muted">对方尚未共享服务。</span>}</Panel>
        </div>}
        {other && !outgoing && !offer && <Merge link={link} other={other} />}
      </div>}
    {message && <Notice>{message}</Notice>}
    {sending && <Modal title="确认发送服务副本" onClose={() => { if (!busy) sendingTo(undefined) }}>
      <div className="stack"><strong>{local.find(s => s.id === sending)?.name} → {link?.origin}</strong>
        <Notice tone="amber">将发送启动命令、程序包和配置，可能包含密钥。请确认接收方可信。数据库、外部卷和运行数据需单独迁移。</Notice>
        <button className="btn btn-primary" disabled={busy} onClick={transfer}>{busy ? '准备中…' : '发送到对方'}</button></div>
    </Modal>}
    {offer && <Modal title="核对迁入服务" onClose={decline}>
      <div className="stack"><strong>{link?.origin} · {offer.clone.platform}</strong>
        <label className="field-label">本机服务名称<input className="input" value={name} onChange={e => rename(e.target.value)} /></label>
        <div>启动命令</div><pre style={{whiteSpace:'pre-wrap',overflowWrap:'anywhere'}}>{offer.command}</pre>
        <details><summary>准备命令、就绪检查与配置</summary><pre style={{whiteSpace:'pre-wrap'}}>{JSON.stringify(offer.options, null, 2)}</pre></details>
        <Notice tone="amber">仅接收信任的代码。确认后将在本机执行准备和启动命令，源服务继续运行。</Notice>
        <div className="vote-actions"><button className="btn btn-secondary" onClick={decline}>拒绝</button>
          <button className="btn btn-primary" disabled={busy || !name.trim()} onClick={receive}>接收并部署</button></div>
      </div>
    </Modal>}
  </>
}

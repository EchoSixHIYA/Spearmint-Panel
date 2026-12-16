import { useEffect, useRef, useState } from 'react'
import { useConsole } from './console-data'
import { Badge, Modal, Notice, PageHeading, Panel, StateBadge } from './ui'
import { timestamp } from './api'
import { Merge } from './grove-merge'
import { errorText, Graft, panel, post, type Endpoint, type Offer, type Shared } from './graft'

function invitation() {
  const params = new URLSearchParams(location.hash.split('?')[1])
  const nonce = params.get('nonce')
  if (window.opener && nonce && /^[a-f0-9-]{36}$/.test(nonce)) {
    try { return { nonce, origin: panel(params.get('from') || '') } }
    catch { return null }
  }
  return null
}

export function Federation() {
  const { session, services, localName } = useConsole()
  const [invite, setInvite] = useState(invitation)
  const [address, edit] = useState('')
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
  const stop = useRef<() => void>(() => {})
  const accepting = useRef(false)
  const active = useRef<Graft | undefined>(undefined)
  const peer = useRef<Endpoint | undefined>(undefined)
  const current = useRef(services)
  current.current = services
  const local = services.data || []

  function record(origin: string, action: string, ids: string[] = []) {
    return post<Endpoint>(session, '/grove/federation', { origin, action, services: ids })
  }
  function disconnect(text = '连接已结束。') {
    stop.current()
    if (active.current) {
      const conn = active.current
      conn.close()
      void record(conn.origin, 'close').catch(() => {})
    }
    active.current = undefined; peer.current = undefined
    accepting.current = false
    connect(undefined); identify(undefined); setInvite(null); select([]); display([]); show(undefined)
    sendingTo(undefined); setOutgoing(undefined); setBusy(false); tell(text)
  }
  useEffect(() => () => { stop.current(); active.current?.close() }, [])
  function attach(port: MessagePort, origin: string, me: Endpoint) {
    stop.current()
    const conn = new Graft(port, origin, session)
    active.current = conn
    connect(conn); setInvite(null); setBusy(false); tell('')
    port.onmessage = event => {
      if (active.current !== conn) return
      const data = event.data
      if (!data || data.close) { disconnect('对方已断开连接。'); return }
      if (data.hello && !peer.current) {
        const hello = data.hello
        if (typeof hello.name !== 'string' || !/^grv1-[a-f0-9]{32}$/.test(hello.realm) ||
            !/^spm1-[a-f0-9]{64}$/.test(hello.node) || hello.realm === me.realm || hello.node === me.node) {
          disconnect('请连接另一个独立的 Grove。'); return
        }
        peer.current = hello; identify(hello)
      }
      if (!peer.current) return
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
  async function authorize() {
    if (!invite) return
    const opener = window.opener
    setBusy(true)
    try {
      const me = await record(invite.origin, 'accept')
      const receive = (event: MessageEvent) => {
        if (event.source !== opener || event.origin !== invite.origin || event.data?.nonce !== invite.nonce || !event.ports[0]) return
        window.opener = null
        history.replaceState(null, '', '#/federation')
        attach(event.ports[0], invite.origin, me)
      }
      window.addEventListener('message', receive)
      const timeout = setTimeout(() => disconnect('邀请已失效，请重新连接。'), 15000)
      stop.current = () => { clearTimeout(timeout); window.removeEventListener('message', receive) }
      opener.postMessage({ ready: invite.nonce }, invite.origin)
    } catch (err) { setBusy(false); tell(errorText(err)) }
  }
  function start() {
    try {
      const origin = panel(address)
      const nonce = crypto.randomUUID()
      const popup = window.open(origin + '/#/federation?' + new URLSearchParams({ nonce, from: location.origin }), '_blank')
      if (!popup) throw Error('请允许浏览器打开目标面板。')
      setBusy(true); tell('等待对方在新窗口确认连接…')
      const ready = async (event: MessageEvent) => {
        if (event.source !== popup || event.origin !== origin || event.data?.ready !== nonce) return
        try {
          const me = await record(origin, 'accept')
          if (stop.current !== cancel) return
          const channel = new MessageChannel()
          attach(channel.port1, origin, me)
          popup.postMessage({ nonce }, origin, [channel.port2])
        } catch (err) { disconnect(errorText(err)) }
      }
      const timeout = setTimeout(() => disconnect('对方未接受，请重新连接。'), 180000)
      function cancel() { clearTimeout(timeout); window.removeEventListener('message', ready) }
      stop.current = cancel
      window.addEventListener('message', ready)
    } catch (err) { tell(errorText(err)) }
  }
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
      !link ? <Panel title={invite ? '收到连接邀请' : '连接另一个 Grove'}>
        <div className="stack">
          {invite ? <strong>{invite.origin}</strong> : <label className="field-label">对方的 HTTPS 面板地址
            <input className="input" type="url" placeholder="https://panel.example.com:8765" disabled={busy}
              value={address} onChange={e => edit(e.target.value)} /></label>}
          <span className="muted">默认不共享服务。两边分别选择共享项，关闭页面或断开后结束共享。</span>
          <div className="vote-actions">
            <button className="btn btn-primary" disabled={busy || (!invite && !address)} onClick={invite ? authorize : start}>
              {invite ? '接受连接' : '打开并连接'}</button>
            {(invite || busy) && <button className="btn btn-secondary" onClick={() => disconnect()}>取消</button>}
          </div>
        </div>
      </Panel> : <div className="stack">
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

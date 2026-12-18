import { uiText } from './i18n'
import { useEffect, useState } from 'react'
import { ApiError } from './api'
import { useConsole } from './console-data'
import { Badge, Panel } from './ui'
import { workspace, workspaceError } from './workspace-api'

type Endpoint = { port: number; bind_ip?: string; https?: boolean }
type Listener = Endpoint & { node_id: string; listening: boolean; advertise_port?: number; origin?: string; native?: boolean }
type Props = { target: string; nodeId: string }
const localOnly = (value: string) => value === 'localhost' || value === '::1' || /^127\./.test(value)
const same = (a: Endpoint, b: Endpoint) => a.port === b.port && a.bind_ip === b.bind_ip && a.https === b.https

function ListenerRow({ target, nodeId, panel = false }: Props & { panel?: boolean }) {
  const { session, onUnauthorized } = useConsole()
  const [current, setCurrent] = useState<Listener>()
  const [draft, edit] = useState('')
  const [bind, setBind] = useState('')
  const [tls, setTls] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  const [verify, setVerify] = useState<Endpoint>()
  const [saved, setSaved] = useState(false)
  const address = bind.trim()
  const lockedTls = Boolean(current?.native || !localOnly(address))
  const next: Endpoint = { port: Number(draft), bind_ip: current?.bind_ip ? address : undefined,
    https: panel ? lockedTls || tls : undefined }
  const valid = /^\d+$/.test(draft) && next.port >= 1024 && next.port <= 65535 && (!current?.bind_ip || address)
  const title = panel ? uiText("网页面板") : 'Mesh'

  // Never offer a remote loopback link: it would open the viewer's own computer.
  const direct = current?.https && current.bind_ip && current.bind_ip !== '0.0.0.0' &&
    (target === 'local' || !localOnly(current.bind_ip)) && /^[0-9a-f:.]+$|^localhost$/.test(current.bind_ip)
    ? 'https://' + (current.bind_ip.includes(':') ? '[' + current.bind_ip + ']' : current.bind_ip) + ':' + current.port
    : undefined

  function report(failure: unknown) {
    if (failure instanceof ApiError) {
      if (failure.status === 401) onUnauthorized()
      if (failure.code === 'UNSUPPORTED_METHOD' || failure.status === 422 || (!current && failure.code === 'INVALID_REQUEST'))
        return setError(uiText("该节点暂不支持此项设置，请先更新目标节点。"))
      if (failure.code === 'CONFLICT' || failure.code === 'MESH_PORT_CHANGED')
        return setError(uiText("监听配置已变更或端口冲突，请刷新后核对。"))
      if (['PANEL_LISTENER_UNAVAILABLE', 'MESH_PORT_UNAVAILABLE', 'INVALID_REQUEST'].includes(failure.code || ''))
        return setError(uiText("无法监听，请检查目标网卡地址、端口占用和证书。"))
    }
    setError(workspaceError(failure))
  }

  function sync(state: Listener) {
    setCurrent(state)
    setBind(state.bind_ip || '')
    edit(String(state.port))
    setTls(Boolean(state.https))
  }

  useEffect(() => {
    const control = new AbortController()
    const { signal } = control
    let timer: number
    async function read(attempt = 0) {
      try {
        const state = await workspace<Listener>(target, session, 'mesh-port', panel ? { kind: 'panel' } : {}, signal)
        if (signal.aborted) return
        if (state.node_id !== nodeId || (panel && !state.origin)) throw new Error('Listener mismatch')
        const confirmed = Boolean(verify && same(state, verify) && state.listening)
        if (verify && !confirmed && attempt < 5) {
          timer = window.setTimeout(() => void read(attempt + 1), 1200)
          return
        }
        sync(state)
        setSaved(confirmed)
        setError(verify && !confirmed ? uiText("尚未确认切换，已重新读取目标节点的配置。") : '')
      } catch (failure) {
        if (signal.aborted) return
        if (verify && attempt < 3 && !(failure instanceof ApiError && failure.status < 500)) {
          timer = window.setTimeout(() => void read(attempt + 1), 1500)
          return
        }
        report(failure)
      }
      setBusy(false)
    }
    setBusy(true)
    void read()
    return () => { control.abort(); window.clearTimeout(timer) }
  }, [nodeId, target, session, verify, panel])

  async function save() {
    if (busy || !current || !valid || same(current, next)) return
    setBusy(true)
    setError('')
    setSaved(false)
    try {
      const result = await workspace<Listener>(target, session, 'mesh-port', {
        ...next, expected_port: current.port, expected_bind_ip: current.bind_ip,
        ...(panel ? { kind: 'panel', expected_https: current.https } : {}),
      })
      if (result.node_id !== nodeId) throw new Error('Listener mismatch')
      // The current browser may have just moved off its own listening port.
      if (panel && result.listening && same(result, next)) {
        sync(result)
        setSaved(true)
        setBusy(false)
        return
      }
    } catch (failure) {
      if (failure instanceof ApiError && failure.status < 500) {
        report(failure)
        setBusy(false)
        return
      }
    }
    // If the route changed before the acknowledgement arrived, only repeat the read.
    setVerify(next)
  }

  return <section className="listener-row">
    <div><strong>{title}</strong>{current && <Badge tone={current.listening ? 'green' : 'amber'}>
      {current.listening ? uiText("正在监听") : uiText("尚未监听")}</Badge>}</div>
    {current && <form onSubmit={e => { e.preventDefault(); void save() }} onChange={() => { setError(''); setSaved(false) }}>
      {current.bind_ip && <label className="field-label">{uiText("监听地址")}
        <input className="input" required maxLength={45} spellCheck={false} disabled={busy} value={bind}
          onChange={e => setBind(e.target.value)} /></label>}
      <label className="field-label">{uiText("端口")}
        <input className="input" type="number" min={1024} max={65535} step={1} required disabled={busy}
          value={draft} onChange={e => edit(e.target.value)} /></label>
      {panel && <label className="listener-tls"><input type="checkbox" checked={next.https} disabled={busy || lockedTls}
        onChange={e => setTls(e.target.checked)} /> HTTPS</label>}
      <button className="btn btn-primary btn-sm" disabled={busy || !valid || same(current, next)}>{uiText("应用")}</button>
      {saved && !busy && <span role="status">{uiText("已确认监听生效")}</span>}
    </form>}
    {busy && <p role="status" className="muted tiny">{uiText("正在核对目标节点的监听状态…")}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {current && panel && <>
      {direct && <p className="tiny"><a href={direct} target="_blank" rel="noopener noreferrer">{direct} ↗</a></p>}
      <p className="muted tiny">{uiText("登记地址 · {0}", current.origin || '')} · {uiText("仅修改监听，不更改登记地址和反向代理。")}</p>
      {localOnly(address) && <p className="muted tiny">{uiText("回环地址仅供本机或本机反向代理访问。")}</p>}
      {address === '0.0.0.0' && <p className="muted tiny">{uiText("将监听所有 IPv4 网卡，包括公网网卡。")}</p>}
      {!current.native && next.https && <p className="muted tiny">{uiText("使用节点自签名证书，浏览器可能提示不受信任。")}</p>}
      {saved && target === 'local' && current.https && <p role="status">{uiText("请通过新的 HTTPS 地址重新打开面板。")}</p>}
    </>}
    {current && !panel && <p className="muted tiny">
      {current.bind_ip ? uiText("填写目标节点的网卡 IP，地址失效后自动重新选取。") : uiText("该节点仅支持修改端口。")}
      {current.advertise_port != null && <strong> {uiText("此节点固定对外公布 TCP")} {current.advertise_port}{uiText("，请同步更新端口映射。")}</strong>}</p>}
  </section>
}

export function NodeListenerPanel(props: Props) {
  const [refresh, reload] = useState(0)
  return <Panel className="mesh-port" title={uiText("监听设置")} action={<button className="btn btn-secondary btn-sm"
    onClick={() => reload(n => n + 1)}>{uiText("刷新")}</button>}>
    <div key={refresh}>
      <ListenerRow {...props} panel />
      <ListenerRow {...props} />
    </div>
    <p className="muted tiny">{uiText("切换前请核对防火墙与端口映射，连接可能短暂中断。")}</p>
  </Panel>
}

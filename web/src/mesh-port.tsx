import { uiText } from './i18n'
import { useEffect, useState } from 'react'
import { ApiError } from './api'
import { useConsole } from './console-data'
import { Badge, Panel } from './ui'
import { workspace, workspaceError } from './workspace-api'

type Listener = { node_id: string; port: number; listening: boolean; advertise_port: number | null }

export function MeshPortPanel({ target, nodeId }: { target: string; nodeId: string }) {
  const { session, onUnauthorized } = useConsole()
  const [current, setCurrent] = useState<Listener>()
  const [draft, edit] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  const [refresh, reload] = useState(0)
  const [verify, setVerify] = useState<number>()
  const [saved, setSaved] = useState(false)
  const port = Number(draft)
  const valid = /^\d+$/.test(draft) && Number.isInteger(port) && port >= 1024 && port <= 65535

  function report(failure: unknown) {
    if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
    setError(failure instanceof ApiError && (failure.code === 'UNSUPPORTED_METHOD' || failure.status === 422)
      ? uiText("该节点版本还不支持修改 Mesh 端口，请先更新目标节点。") : workspaceError(failure))
  }

  useEffect(() => {
    const control = new AbortController()
    const { signal } = control
    let timer: number
    async function read(attempt = 0) {
      try {
        const state = await workspace<Listener>(target, session, 'mesh-port', {}, signal)
        if (signal.aborted) return
        if (state.node_id !== nodeId) throw new Error('Node mismatch')
        setCurrent(state)
        if (verify !== undefined && (state.port !== verify || !state.listening) && attempt < 5) {
          timer = window.setTimeout(() => void read(attempt + 1), 1200)
          return
        }
        edit(String(state.port))
        setSaved(verify === state.port && state.listening)
        setError(verify !== undefined && verify !== state.port ? uiText("尚未确认切换，已重新读取目标节点的配置。") : '')
      } catch (failure) {
        if (signal.aborted) return
        if (verify !== undefined && attempt < 3 && !(failure instanceof ApiError && failure.status < 500)) {
          timer = window.setTimeout(() => void read(attempt + 1), 1500)
          return
        }
        setCurrent(undefined)
        report(failure)
      }
      setBusy(false)
    }
    void read()
    return () => { control.abort(); window.clearTimeout(timer) }
  }, [nodeId, target, session, refresh, verify])

  async function save() {
    if (busy || !current || !valid || port === current.port) return
    setBusy(true)
    setError('')
    setSaved(false)
    try {
      await workspace<Listener>(target, session, 'mesh-port', { port, expected_port: current.port })
    } catch (failure) {
      if (failure instanceof ApiError && failure.status < 500) {
        report(failure)
        setBusy(false)
        return
      }
      // A missing acknowledgement can mean the old path closed. Only repeat the read.
    }
    setVerify(port)
    reload(n => n + 1)
  }
  return <Panel className="mesh-port" title={uiText("Mesh 监听端口")} action={<button className="btn btn-secondary btn-sm"
    disabled={busy} onClick={() => { setBusy(true); setVerify(undefined); reload(n => n + 1) }}>{uiText("刷新")}</button>}>
    {current && <form onSubmit={e => { e.preventDefault(); void save() }}>
      <Badge tone={current.listening ? 'green' : 'amber'}>{current.listening ? uiText("正在监听") : uiText("尚未监听")} TCP {current.port}</Badge>
      <input aria-label={uiText("新的 Mesh 监听端口")} type="number" min={1024} max={65535} step={1} required disabled={busy}
        value={draft} onChange={e => { edit(e.target.value); setError(''); setSaved(false) }} />
      <button className="btn btn-primary btn-sm" disabled={busy || !valid || port === current.port}>{uiText("应用端口")}</button>
      {saved && !busy && <span role="status">{uiText("已确认新端口正在监听")}</span>}
    </form>}
    {busy && <p role="status" className="muted tiny">{current ? uiText("正在核对目标节点的监听状态…") : uiText("正在读取监听端口…")}</p>}
    {error && <p className="error" role="alert">{error}</p>}
    {current && <p className="muted tiny">{uiText("请先在云端和主机防火墙放行新 TCP 端口。切换时连接可能短暂中断，面板地址不变。")}
      {current.advertise_port != null && <strong> {uiText("此节点固定对外公布 TCP")} {current.advertise_port}{uiText("，请同步更新端口映射。")}</strong>}</p>}
  </Panel>
}

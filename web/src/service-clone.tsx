import { uiText } from './i18n'
import { useEffect, useState } from 'react'
import { api, ApiError, type Session } from './api'
import { sessionScope } from './membership'
import { useConsole, refreshConsole } from './console-data'
import { localServiceHref, remoteServiceHref } from './grove-navigation'
import { Badge, bytes, Icon, Loading, Modal, Notice } from './ui'
import { withReturn, workspaceError } from './workspace-api'

type Plan = {
  kind: 'package' | 'docker'; command: string; directory?: string; fingerprint: string
  options: { data_paths: string[]; prepare: string; readiness: { mode: string } }
  clone: { node: string; platform: string; autostart: boolean; config_path?: string }
}
type Capability = { platform?: string; clone?: number }
type Receipt = {
  id: string; status: 'running' | 'succeeded' | 'failed'; target: string; phase: string; name: string
  size: number; received: number; waiting?: boolean; error?: string; service_id?: string
}

function post<T>(path: string, session: Session, body: object, signal?: AbortSignal) {
  const timeout = AbortSignal.timeout(25000)
  return api<T>(path, { method: 'POST', body: JSON.stringify(body),
    headers: { 'X-CSRF-Token': session.csrf_token, 'Content-Type': 'application/json' },
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout })
}

function savedJob(key: string) {
  try {
    const value = sessionStorage.getItem(key)
    if (value && /^[a-f0-9]{32}$/.test(value)) return value
  } catch { /* The active request still has an ID. */ }
}

export function CloneService({ source, serviceId, name, nodeName, onClose }: {
  source: string; serviceId: string; name: string; nodeName: string; onClose: () => void
}) {
  const { session, local, networkNodes: listedNodes, onUnauthorized } = useConsole()
  const key = ['spearmint-clone', sessionScope(session), source, serviceId].join('/')
  const [job, setJob] = useState(() => savedJob(key))
  const [receipt, setReceipt] = useState<Receipt>()
  const [plan, setPlan] = useState<Plan>()
  const [target, setTarget] = useState(''), [newName, setName] = useState(name)
  const [busy, setBusy] = useState(false), [error, setError] = useState('')
  const [revision, reload] = useState(0)
  const [capabilities, setCapabilities] = useState<Record<string, Capability | null>>({})
  const sourceId = plan?.clone.node ?? (source === 'local' ? local.data?.node_id : source)
  const candidates = listedNodes.filter(node => node.id !== sourceId && (!node.peer?.graft || node.peer.graft.management) && (node.local || node.peer?.enabled)
    && !['disabled', 'quarantined'].includes(node.status))
  const query = candidates.filter(node => ['online', 'idle'].includes(node.status)).map(node => node.id).sort().join(',')
  const targetNode = candidates.find(node => node.id === target)
  const label = (id: string) => listedNodes.find(node => node.id === id)?.name ?? id
  function reason(id: string) {
    if (!query.split(',').includes(id)) return uiText("未连通")
    const result = capabilities[id]
    if (result === undefined) return uiText("核对中…")
    if (!result) return uiText("暂不可用")
    if (!result.clone) return uiText("需更新面板")
    if (!result.platform || result.platform !== plan?.clone.platform) return result.platform || uiText("平台不支持")
    return ''
  }

  useEffect(() => {
    if (job) return
    const controller = new AbortController()
    const signal = controller.signal
    setError(''); setPlan(undefined)
    post<Plan>('/peers/' + source + '/service-deployment/clone-plan', session, { service_id: serviceId }, signal)
      .then(value => { if (!signal.aborted) setPlan(value) })
      .catch(failure => {
        if (signal.aborted) return
        if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
        setError(failure instanceof ApiError && ['INVALID_REQUEST', 'UNSUPPORTED_METHOD'].includes(failure.code ?? '')
          ? uiText("源节点需要更新 Spearmint 后才能克隆服务。") : workspaceError(failure))
      })
    return () => controller.abort()
  }, [source, serviceId, session, onUnauthorized, job, revision])

  useEffect(() => {
    if (!plan || job || !query) return
    const controller = new AbortController()
    const ids = query.split(',')
    async function check() {
      while (!controller.signal.aborted && ids.length) {
        const id = ids.shift()!
        let result: Capability | null = null
        try {
          result = await post<Capability>('/peers/' + id + '/service-deployment/capabilities', session, {}, controller.signal)
        } catch (failure) {
          if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
        }
        if (!controller.signal.aborted) setCapabilities(previous => ({ ...previous, [id]: result }))
      }
    }
    void check(); void check()
    return () => controller.abort()
  }, [query, plan, session, job, onUnauthorized])

  useEffect(() => {
    if (!job) return
    const controller = new AbortController()
    let timer: number
    async function read() {
      try {
        const result = await api<Receipt>('/service-clones/' + job, { signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]) })
        if (controller.signal.aborted) return
        setReceipt(result); setError('')
        if (result.status !== 'running') { refreshConsole(); return }
      } catch (failure) {
        if (controller.signal.aborted) return
        if (failure instanceof ApiError && failure.status === 401) { onUnauthorized(); return }
        if (failure instanceof ApiError && failure.status === 404) { setError(failure.message); setReceipt(undefined); return }
        setError(uiText("正在重新查询克隆进度…"))
      }
      timer = window.setTimeout(() => void read(), 1200)
    }
    void read()
    return () => { controller.abort(); window.clearTimeout(timer) }
  }, [job, onUnauthorized])

  function remember(id?: string) {
    try { if (id) sessionStorage.setItem(key, id); else sessionStorage.removeItem(key) } catch { /* optional */ }
    setJob(id)
  }
  async function submit() {
    if (!plan || !targetNode || reason(target) || !newName.trim() || busy) return
    const id = crypto.randomUUID().replaceAll('-', '')
    setBusy(true); setError('')
    try {
      const result = await post<Receipt>('/service-clones', session, { job: id, service_id: serviceId, source: plan.clone.node,
        target, name: newName.trim(), fingerprint: plan.fingerprint })
      setReceipt(result); remember(id)
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      if (failure instanceof ApiError && failure.status < 500) setError(failure.message)
      else remember(id)
    } finally { setBusy(false) }
  }
  const href = receipt?.service_id && withReturn(receipt.target === local.data?.node_id
    ? localServiceHref(receipt.service_id) : remoteServiceHref(receipt.target, receipt.service_id))
  return <Modal className="service-clone" title={uiText("克隆服务 ·") + " " + name} onClose={() => { if (!busy) onClose() }}>
    {error && <Notice tone="amber">{error}</Notice>}
    {job ? <>
      {receipt ? <div className="stack" role="status">
        <div className="clone-route"><Icon name="server" size={17} />{nodeName}<Icon name="arrow-right" size={15} />
          <strong>{label(receipt.target)} · {receipt.name}</strong></div>
        <strong>{receipt.waiting ? uiText("正在等待节点响应，稍后自动重试") : receipt.phase}</strong>
        {receipt.size > 0 && <div><progress value={receipt.received} max={receipt.size} aria-label={uiText("克隆传输进度")} />
          <small>{bytes(receipt.received)} / {bytes(receipt.size)}</small></div>}
        {receipt.error && <Notice tone="amber">{receipt.error}</Notice>}
        {receipt.status === 'running' && <small className="muted">{uiText("收起后继续执行。再次打开此服务的克隆窗口可查看进度。")}</small>}
      </div> : !error && <Loading />}
      <div className="modal-actions">
        {receipt?.status !== 'running' && (receipt || error) && <button type="button" className="btn btn-secondary" onClick={() => {
          remember(); setReceipt(undefined); setTarget(''); setCapabilities({}); setError('')
        }}>{uiText("新建克隆")}</button>}
        {href ? <a className="btn btn-primary" href={href} onClick={onClose}>{uiText("查看目标服务")}<Icon name="arrow-right" size={15} /></a>
          : <button type="button" className="btn btn-primary" onClick={onClose}>{receipt?.status === 'running' ? uiText("收起") : uiText("关闭")}</button>}
      </div>
    </> : <>
      {plan ? <form className="stack" onSubmit={event => { event.preventDefault(); void submit() }}>
        <div className="clone-route"><Icon name="server" size={17} /><strong>{nodeName}</strong><Badge tone="green">{plan.clone.platform}</Badge></div>
        <div className="clone-fields"><label>{uiText("目标节点")}<select className="input" value={target} disabled={busy} required
          onChange={event => setTarget(event.target.value)}>
          <option value="">{uiText("选择同系统、同架构节点")}</option>
          {candidates.map(node => <option key={node.id} value={node.id} disabled={!!reason(node.id)}>
            {node.name}{reason(node.id) ? ' · ' + reason(node.id) : ''}</option>)}
        </select></label>
        <label>{uiText("副本名称")}<input className="input" required maxLength={80} disabled={busy} value={newName}
          onChange={event => setName(event.target.value)} /></label></div>
        <div className="clone-summary">
          {plan.directory && <div><span>{uiText("复制目录")}</span><code>{plan.directory}</code></div>}
          {plan.clone.config_path && <div><span>{uiText("配置文件")}</span><code>{plan.clone.config_path}</code></div>}
          <div><span>{uiText("开机自启")}</span><strong>{plan.clone.autostart ? uiText("开启") : uiText("关闭")}</strong></div>
          <details><summary>{uiText("启动与就绪检查")}</summary>
            {plan.options.prepare && <pre>{plan.options.prepare}</pre>}
            <pre>{plan.command}</pre><small>{uiText("就绪检查 ·")} {plan.options.readiness.mode === 'process' ? uiText("进程持续运行") : plan.options.readiness.mode}</small>
          </details>
        </div>
        <p className="muted tiny">{plan.kind === 'docker'
          ? uiText("目标节点拉取并核对相同镜像，用原命令启动独立容器。不会复制数据卷。")
          : uiText("代码和配置可能包含密钥。") +
            (plan.options.data_paths.length ? uiText("持久化目录") + " " + plan.options.data_paths.join('、') + " " + uiText("仅复制已声明的配置文件。") : uiText("请确认目录中没有需要排除的业务数据。"))}
          {uiText("副本将立即启动，源服务保持原状。")}</p>
        <div className="modal-actions"><button type="button" className="btn btn-secondary" disabled={busy}
          onClick={() => { setCapabilities({}); reload(value => value + 1) }}>{uiText("重新检查")}</button>
          <button className="btn btn-primary" disabled={!targetNode || !!reason(target) || !newName.trim() || busy}>
            <Icon name="copy" size={15} />{busy ? uiText("正在提交…") : uiText("克隆并启动")}</button></div>
      </form> : error ? <div className="modal-actions"><button className="btn btn-secondary" onClick={() => reload(value => value + 1)}>{uiText("重新检查")}</button></div> : <Loading />}
    </>}
  </Modal>
}

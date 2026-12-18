import { uiText } from './i18n'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { ApiError, api, timestamp } from './api'
import { sessionScope } from './membership'
import { refreshConsole, useConsole } from './console-data'
import { localServiceHref, remoteServiceSyncHref } from './grove-navigation'
import { useUnsavedChanges } from './navigation-guard'
import { Badge, bytes, Icon, Loading, Notice, Tabs } from './ui'
import { returnRoute, withReturn } from './workspace-api'
import './service-deployment.css'
import { defaultOptions, DeploymentSettings, type DeploymentOptions } from './deployment-options'
import { deploymentBackoff, digestBytes, digestFile, retryDeploymentRequest, temporaryDeploymentFailure, uploadMissingChunks } from './deployment-transfer'
import { HostServiceAuthorization } from './host-service-authorization'

type Job = { id: string; service_id?: string; kind: string; name: string; command: string; filename: string;
  status: string; phase: string; size: number; offset: number; error?: string; log?: string; rolled_back?: boolean; updated_at: number;
  received?: number[]; received_bytes?: number; upload_chunk?: number; expected_sha256?: string; readiness_result?: { status: string; mode: string; detail?: string } }
type Service = { id: string; name: string; driver: string; version?: number; command?: string;
  deployment?: { source?: string; kind?: string; directory?: string } }
export function deployedBySpearmint(service: Service) {
  return service.deployment?.source === 'managed' || ['package', 'docker'].includes(service.deployment?.kind || '')
}
type History = { jobs: Job[]; can_update: boolean; can_rollback: boolean; options: DeploymentOptions }
const ended = (job?: Job) => !!job && ['succeeded', 'failed', 'cancelled'].includes(job.status)
const storageKey = (target: string, service?: Service) => `spearmint-deploy/${target}/${service?.id || 'new'}`
function saved(key: string): string | undefined { try { const value = localStorage.getItem(key); return value && /^[a-f0-9]{32}$/.test(value) ? value : undefined } catch { return undefined } }

export function ServiceDeployment({ target, service, onChanged, onOpen }: { target: string; service?: Service; onChanged?: () => void; onOpen?: () => void }) {
  const { session, onUnauthorized } = useConsole()
  const key = storageKey(target, service) + '/' + sessionScope(session)
  const [jobId, setJobId] = useState(() => saved(key))
  const [job, setJob] = useState<Job>()
  const [kind, setKind] = useState(service?.driver === 'docker' ? 'docker' : 'package')
  const [name, setName] = useState(service?.name || '')
  const [command, setCommand] = useState(service?.command || '')
  const [file, setFile] = useState<File>()
  const [directory, setDirectory] = useState('')
  const [history, setHistory] = useState<History>()
  const [capable, setCapable] = useState<boolean>()
  const [settings, setSettings] = useState<DeploymentOptions>(defaultOptions)
  const [hashProgress, setHashProgress] = useState<number>()
  const [waitingForUpload, setWaitingForUpload] = useState(false)
  const [recoverable, setRecoverable] = useState<Job[]>([])
  const [error, setError] = useState(''), [busy, setBusy] = useState(false), [dirty, setDirty] = useState(false)
  const [revision, setRevision] = useState(0)
  const [dockerAuthorization, setDockerAuthorization] = useState(false)
  const active = useRef(true), working = useRef(false)
  const uploadRequest = useRef<AbortController | undefined>(undefined)
  useEffect(() => { active.current = true; return () => { active.current = false; uploadRequest.current?.abort() } }, [])
  useUnsavedChanges(dirty || busy)
  async function call<T>(action: string, body: object, signal?: AbortSignal): Promise<T> {
    const timeout = AbortSignal.timeout(30_000)
    return api<T>(`/peers/${encodeURIComponent(target)}/service-deployment/${action}`, {
      method: 'POST', headers: { 'X-CSRF-Token': session.csrf_token }, body: JSON.stringify(body),
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    })
  }
  function fail(failure: unknown) {
    if (!active.current) return
    if (failure instanceof ApiError && failure.status === 401) { onUnauthorized(); return }
    if (failure instanceof ApiError && failure.code === 'UNSUPPORTED_METHOD') {
      setError(uiText("目标节点尚不支持服务部署，请先通过 Grove 群组更新升级该节点。")); return
    }
    setError(failure instanceof ApiError ? failure.message : uiText("暂时无法获取部署回执。任务已保存，可查询后继续。"))
  }
  function remember(value?: string, updateState = true) {
    try { if (value) localStorage.setItem(key, value); else localStorage.removeItem(key) } catch { /* Optional persistence. */ }
    if (active.current && updateState) setJobId(value)
  }
  function changed() { refreshConsole(); onChanged?.(); setRevision(value => value + 1) }
  useEffect(() => {
    let live = true
    void call<{ deployment: number; code_ownership?: number; docker_authorization?: number }>('capabilities', {}).then(result => { if (live) { setCapable(result.deployment >= 2 && result.code_ownership === 1); setDockerAuthorization(result.docker_authorization === 1); if (result.deployment < 2 || result.code_ownership !== 1) setError(uiText("请通过群组更新升级目标节点，以使用独立的一键部署和已有代码登记流程。")) } }).catch(failure => { if (live) { setCapable(false); if (failure instanceof ApiError && failure.status === 404) setError(uiText("目标节点尚不支持服务部署，请先通过 Grove 群组更新升级该节点。")); else fail(failure) } })
    return () => { live = false }
  }, [target, session])
  useEffect(() => {
    if (!service || !capable) return
    let live = true
    void call<History>('history', { service_id: service.id }).then(result => { if (live) { setHistory(result); if (!dirty) setSettings(result.options) } }).catch(failure => { if (live) fail(failure) })
    return () => { live = false }
  }, [service?.id, capable, revision])
  useEffect(() => {
    if (!capable || jobId) return
    let live = true
    void call<{ jobs: Job[] }>('list', {}).then(result => { if (live) setRecoverable(result.jobs.filter(item => !ended(item) && (!service || item.service_id === service.id))) }).catch(fail)
    return () => { live = false }
  }, [capable, jobId, revision])
  useEffect(() => {
    if (!jobId || !capable || busy) return
    let live = true, timer: number | undefined
    const query = new AbortController()
    async function poll() {
      let delay = 1500
      try {
        const next = await call<Job>('status', { job: jobId }, query.signal)
        if (!live) return
        setJob(next)
        if (ended(next)) { changed(); return }
      } catch (failure) {
        if (!live) return
        if (temporaryDeploymentFailure(failure)) delay = 4000
        else {
          if (failure instanceof ApiError && failure.code === 'NOT_FOUND') remember()
          fail(failure)
        }
      }
      if (live) timer = window.setTimeout(() => void poll(), delay)
    }
    void poll()
    return () => { live = false; query.abort(); clearTimeout(timer) }
  }, [jobId, capable, target, busy])

  async function transfer(current: Job, signal: AbortSignal, input?: File, verified = false) {
    if (ended(current) || current.status === 'deploying') return
    const backoff = deploymentBackoff(signal, setWaitingForUpload)
    if (current.size && (current.received_bytes ?? current.offset) < current.size) {
      if (!input || input.name !== current.filename || input.size !== current.size) throw new Error(uiText("请重新选择同一份服务包以继续上传。"))
      if (!verified) {
        setHashProgress(0)
        const digest = await digestFile(input, setHashProgress, () => !signal.aborted)
        setHashProgress(undefined)
        if (digest !== current.expected_sha256) throw new Error(uiText("所选服务包与原任务不同，请选择同一份文件，或取消原任务重新部署。"))
      }
      await uploadMissingChunks({ file: input, chunkSize: current.upload_chunk || 262144, initial: current, signal, backoff,
        readStatus: () => call<Job>('status', { job: current.id }, signal),
        write: (offset, data) => api<{ received_bytes: number }>(`/peers/${encodeURIComponent(target)}/service-deployment-upload/${current.id}?offset=${offset}`, {
          method: 'PUT', headers: { 'X-CSRF-Token': session.csrf_token, 'X-Chunk-SHA256': digestBytes(data), 'Content-Type': 'application/octet-stream' },
          body: data, signal: AbortSignal.any([signal, AbortSignal.timeout(60_000)]),
        }),
        onProgress: value => {
          if (!signal.aborted) setJob(old => old ? { ...old, received_bytes: Math.max(old.received_bytes ?? old.offset, value) } : old)
        },
      })
    }
    signal.throwIfAborted()
    const launch = () => call<Job>('launch', { job: current.id }, signal)
    const next = current.size ? await retryDeploymentRequest(launch, backoff) : await launch()
    setJob(next); setDirty(false)
  }
  async function start(event?: FormEvent, rollback = false) {
    event?.preventDefault()
    if (working.current) return
    working.current = true; setBusy(true); setError('')
    const { signal } = uploadRequest.current = new AbortController()
    const identifier = crypto.randomUUID().replaceAll('-', '')
    let begun = false
    try {
      // Remember before sending: a lost response is queried with the same identifier.
      remember(identifier, false)
      let digest: string | undefined
      if (!rollback && kind !== 'docker' && file) {
        setHashProgress(0)
        digest = await digestFile(file, setHashProgress, () => !signal.aborted)
        setHashProgress(undefined)
      }
      const begin = () => call<Job>('begin', { job: identifier, kind: rollback ? 'rollback' : kind === 'docker' ? 'docker' : file ? 'package' : 'command',
        name: name.trim(), command: rollback ? '' : command, service_id: service?.id || null, version: service?.version || null,
        filename: !rollback && kind !== 'docker' && file ? file.name : '', size: !rollback && kind !== 'docker' && file ? file.size : 0,
        options: { ...settings, data_paths: settings.data_paths.map(path => path.trim()).filter(Boolean) }, ...(digest ? { sha256: digest } : {}),
        ...(!service && kind !== 'docker' ? { directory: directory.trim() } : {}) }, signal)
      const next = digest ? await retryDeploymentRequest(begin, deploymentBackoff(signal, setWaitingForUpload)) : await begin()
      setWaitingForUpload(false)
      begun = true
      if (!active.current) return
      remember(identifier)
      setJob(next)
      await transfer(next, signal, file, true)
    } catch (failure) {
      if (!begun && failure instanceof ApiError && failure.status >= 400 && failure.status < 500) remember()
      else if (active.current) remember(identifier)
      if (failure instanceof Error && !(failure instanceof ApiError) && active.current) setError(failure.message)
      else fail(failure)
    } finally { working.current = false; if (active.current) { setBusy(false); setHashProgress(undefined); setWaitingForUpload(false) } }
  }
  async function resume() {
    if (!jobId || working.current) return
    working.current = true; setBusy(true); setError('')
    const { signal } = uploadRequest.current = new AbortController()
    try {
      const read = () => call<Job>('status', { job: jobId }, signal)
      const latest = job?.size ? await retryDeploymentRequest(read, deploymentBackoff(signal, setWaitingForUpload)) : await read()
      if (signal.aborted) return
      setWaitingForUpload(false)
      setJob(latest)
      await transfer(latest, signal, file)
    }
    catch (failure) {
      if (!signal.aborted && failure instanceof Error && !(failure instanceof ApiError)) setError(failure.message)
      else fail(failure)
    }
    finally { working.current = false; if (active.current) { setBusy(false); setHashProgress(undefined); setWaitingForUpload(false) } }
  }
  const pending = !!jobId && !ended(job)
  const href = job?.service_id ? withReturn(target === 'local' ? localServiceHref(job.service_id) : remoteServiceSyncHref(target, job.service_id), returnRoute()) : undefined
  return <div className="stack service-deployment">
    {error && <Notice tone="amber">{error}</Notice>}
    {capable && kind === 'docker' && dockerAuthorization && <div className="button-row">
      <HostServiceAuthorization nodeId={target} session={session} onUnauthorized={onUnauthorized} scope="docker"
        onAuthorized={() => { setError(''); setRevision(value => value + 1) }} disabled={busy || !!jobId && !ended(job)} />
    </div>}
    {capable === undefined && <Loading label={uiText("正在读取目标节点的部署能力…")} />}
    {hashProgress !== undefined && <small className="muted" role="status">{uiText("正在校验服务包 ·")} {bytes(hashProgress)} / {bytes(file?.size || 0)}</small>}
    {waitingForUpload && <small className="muted" role="status">{uiText("目标节点暂时繁忙，正在等待自动重试…")}</small>}
    {capable && !jobId && recoverable.length > 0 && <div className="button-row"><small className="muted">{uiText("目标节点有未完成任务：")}</small>{recoverable.map(item => <button key={item.id} className="btn btn-secondary" onClick={() => { remember(item.id); setJob(undefined) }}>{item.name} · {item.phase}</button>)}</div>}
    {capable && !jobId && <form className="stack" onSubmit={event => void start(event)} onChange={() => setDirty(true)}>
      {!service && <Tabs label={uiText("部署方式")} current={kind} onChange={value => {
        if (value !== kind) { setKind(value); setFile(undefined) }
      }} items={[{ id: 'package', label: uiText("程序包"), icon: 'package' }, { id: 'docker', label: uiText("Docker 单容器"), icon: 'layers' }]} />}
      {!service && <label><span>{uiText("服务名称")} <small className="registration-optional">{uiText("可选")}</small></span>
        <input className="input" placeholder={uiText("例如 Web 应用")} maxLength={80} value={name} onChange={event => setName(event.target.value)} /></label>}
      {kind !== 'docker' && <label>{service ? uiText("新版服务包（只修改命令时可留空）") : <span>{uiText("服务压缩包")} <small className="registration-optional">{uiText("可选")}</small></span>}
        <span className="deployment-package-picker">
          <Icon name={file ? 'file-text' : 'package'} size={21} />
          <span className="deployment-package-description">
            {file && <strong>{file.name}</strong>}
            <small>{file ? bytes(file.size) : uiText("支持 ZIP、TAR 及其压缩格式")}</small>
          </span>
          <span className="btn btn-secondary btn-small" aria-hidden="true">{file ? uiText("更换文件") : uiText("选择文件")}</span>
          <input type="file" aria-label={service ? uiText("新版服务包") : uiText("服务压缩包")} accept=".zip,.tar,.tar.gz,.tgz,.tar.xz,.tar.bz2"
            onChange={event => setFile(event.target.files?.[0])} />
        </span></label>}
      <label><span className="registration-command-label"><Icon name="terminal" size={15} />{kind === 'docker' ? uiText("Docker 启动命令") : uiText("启动命令")}</span><textarea aria-label={kind === 'docker' ? uiText("Docker 启动命令") : uiText("启动命令")} className="input deploy-command" required rows={service ? 5 : 4} maxLength={8192} value={command}
        placeholder={kind === 'docker' ? 'docker run -d --name my-app -p 8080:8080 my-image:latest' : 'python hello.py --port 8080'} onChange={event => setCommand(event.target.value)} /></label>
      <p className="muted tiny">{kind === 'docker' ? uiText("自动拉取镜像并按容器 ID 托管；后台运行和自动删除参数由 Spearmint 统一处理。") : uiText("Spearmint 自动进入本次部署的代码目录后执行命令，无需填写 cd。支持后续上传新版代码和回滚。")}</p>
      {kind !== 'docker' && !service && <details className="deployment-location"><summary>{uiText("指定部署目录（可选）")}</summary><label>{uiText("部署目录")}<input aria-label={uiText("部署目录")} className="input" value={directory} onChange={event => setDirectory(event.target.value)} placeholder={uiText("留空使用 Spearmint 专用目录；也可填写目标节点上的空目录")} /></label><p className="muted tiny">{uiText("默认使用 Spearmint 数据目录下的独立应用目录。自定义位置用于存放代码版本和持久数据。")}</p></details>}
      {service?.deployment?.directory && <small className="muted">{uiText("部署目录：")}{service.deployment.directory}</small>}
      {kind === 'docker' && <p className="muted tiny">{uiText("自动保留已有卷与绑定目录，镜像声明的数据卷和 /data 使用持久卷。请将需要保留的数据放入这些目录。")}</p>}
      <DeploymentSettings value={settings} onChange={value => { setSettings(value); setDirty(true) }} docker={kind === 'docker'} />
      <div className={service ? 'button-row' : 'button-row registration-submit'}><button className="btn btn-primary" disabled={busy || (!!history && !history.can_update)} type="submit"><Icon name="package" size={16} />{service ? uiText("更新并启动") : uiText("部署并启动")}</button>
        {service && history?.can_rollback && <button className="btn btn-secondary" type="button" disabled={busy} onClick={() => { if (confirm(uiText("回滚到上一版并重启此服务？应用数据目录保持原样。"))) void start(undefined, true) }}>{uiText("回滚上一版")}</button>}</div>
      {service && <p className="muted tiny">{uiText("更新会短暂停止服务；启动失败自动恢复上一版，最多保留一份回滚版本。")}</p>}
    </form>}
    {jobId && <div className="stack deployment-progress" role="status">
      {!job ? <Loading label={uiText("正在查询原部署任务…")} /> : <>
        <div className="button-row"><strong>{job.phase}</strong><Badge tone={job.status === 'succeeded' ? 'green' : ended(job) ? 'amber' : 'neutral'}>{job.status === 'succeeded' ? uiText("已完成") : job.status === 'failed' ? uiText("失败") : job.status === 'cancelled' ? uiText("已取消") : uiText("进行中")}</Badge></div>
        {job.size > 0 && <><progress max={job.size} value={job.received_bytes ?? job.offset} aria-label={uiText("服务包上传进度")} /><small className="muted">{bytes(job.received_bytes ?? job.offset)} / {bytes(job.size)} {uiText("· 断线后可继续上传")}</small></>}
        {job.readiness_result && <small className="muted">{uiText("就绪检查 ·")} {job.readiness_result.status === 'ready' ? uiText("通过") : job.readiness_result.detail || uiText("等待应用就绪")}</small>}
        {job.error && <Notice tone="amber">{job.error}{job.rolled_back && <p>{uiText("已恢复上一版服务。")}</p>}</Notice>}
        {job.log && <details open={job.status === 'failed'}><summary>{uiText("部署输出")}</summary><pre className="command-block deployment-output">{job.log}</pre></details>}
        {job.status === 'uploading' && !busy && <label>{uiText("继续上传同一份服务包")}<input type="file" onChange={event => setFile(event.target.files?.[0])} /></label>}
      </>}
      <div className="button-row">
        {job && ['ready', 'uploading'].includes(job.status) && <><button className="btn btn-primary" disabled={busy} onClick={() => void resume()}>{uiText("继续部署")}</button><button className="btn btn-secondary" disabled={busy} onClick={() => void call<Job>('cancel', { job: jobId }).then(next => { setJob(next); setDirty(false) }).catch(fail)}>{uiText("取消任务")}</button></>}
        {href && ended(job) && <a className="btn btn-primary" href={href} onClick={event => { if (onOpen && !event.ctrlKey && !event.metaKey && !event.shiftKey) { event.preventDefault(); onOpen() } }}>{uiText("打开服务")}</a>}
        {!pending && <button className="btn btn-secondary" disabled={busy} onClick={() => { remember(); setJob(undefined); setFile(undefined); setError(''); changed() }}>{service ? uiText("返回更新配置") : uiText("继续部署其他服务")}</button>}
        {pending && !busy && <button className="btn btn-secondary" onClick={() => void call<Job>('status', { job: jobId }).then(setJob).catch(fail)}>{uiText("查询原任务")}</button>}
      </div>
      {pending && <p className="muted tiny">{uiText("任务保存在目标节点。开始部署后关闭页面，目标节点仍会继续执行。")}</p>}
    </div>}
    {service && history && history.jobs.length > 0 && <details className="deployment-history"><summary>{uiText("部署与更新记录")}</summary><div className="table-wrap"><table className="data-table"><thead><tr><th>{uiText("时间")}</th><th>{uiText("动作")}</th><th>{uiText("结果")}</th><th>{uiText("说明")}</th></tr></thead><tbody>{history.jobs.map(item => <tr key={item.id}><td>{timestamp(item.updated_at)}</td><td>{item.kind === 'rollback' ? uiText("回滚") : item.filename ? uiText("程序包") : item.kind === 'docker' ? 'Docker' : uiText("启动命令")}</td><td>{item.phase}</td><td>{item.error || '—'}</td></tr>)}</tbody></table></div></details>}
  </div>
}

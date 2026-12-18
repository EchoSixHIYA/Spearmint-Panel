import { uiText } from './i18n'
import { useEffect, useState } from 'react'
import { ApiError } from './api'
import { useConsole } from './console-data'
import { useUnsavedChanges } from './navigation-guard'
import { Icon, Loading, Notice } from './ui'
import { workspace, workspaceError } from './workspace-api'

export type ConfigBinding = { id: string; name: string; version?: number; endpoint?: string | null; config_path?: string | null }
type ConfigFile = { path: string; revision: string; version: number; content: string }
const normalize = (value: string) => value.replace(/\r\n?/g, '\n')

export function ServiceConfigEditor({ target, service, disabled, onChanged }: {
  target: string; service: ConfigBinding; disabled?: boolean; onChanged: () => void
}) {
  const { session, onUnauthorized } = useConsole()
  const [updated, setUpdated] = useState<ConfigBinding>()
  const binding = updated && (updated.version ?? 0) >= (service.version ?? 0) ? updated : service
  const configured = binding.config_path || ''
  const [path, setPath] = useState(configured)
  const [file, setFile] = useState<ConfigFile>()
  const [content, setContent] = useState('')
  const [busy, setBusy] = useState(false)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)
  const [readVersion, setReadVersion] = useState(0)
  const dirty = !!file && content !== normalize(file.content)
  const bindingChanged = !!file && file.version !== binding.version
  useUnsavedChanges(busy || dirty || configured !== path.trim())

  function report(failure: unknown) {
    if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
    setError(workspaceError(failure))
  }

  useEffect(() => {
    const request = new AbortController()
    setFile(undefined); setContent(''); setSaved(false); setError('')
    if (!configured) { setLoading(false); return }
    setLoading(true)
    void workspace<ConfigFile>(target, session, 'config-read', { service_id: service.id }, request.signal)
      .then(value => {
        if (!request.signal.aborted) { setFile(value); setContent(normalize(value.content)) }
      })
      .catch(failure => { if (!request.signal.aborted) report(failure) })
      .finally(() => { if (!request.signal.aborted) setLoading(false) })
    return () => request.abort()
  }, [target, service.id, readVersion, session.csrf_token, onUnauthorized])

  async function savePath() {
    if (busy || path.trim() === configured || dirty && !confirm(uiText("更换路径会放弃当前未保存的修改。继续？"))) return
    setBusy(true); setSaved(false); setError('')
    try {
      const next = await workspace<ConfigBinding>(target, session, 'edit', {
        service_id: binding.id, version: binding.version, name: binding.name, endpoint: binding.endpoint, config_path: path.trim(),
      })
      setPath(next.config_path || '')
      setUpdated(next)
      setReadVersion(value => value + 1)
      onChanged()
    } catch (failure) { report(failure) }
    finally { setBusy(false) }
  }

  async function saveContent() {
    if (!file || busy || !dirty) return
    if (new TextEncoder().encode(content).length > 64 * 1024) {
      setError(uiText("配置文件最多支持 64 KiB。"))
      return
    }
    setBusy(true); setSaved(false); setError('')
    try {
      const next = await workspace<ConfigFile>(target, session, 'config-save', {
        service_id: service.id, version: file.version, revision: file.revision, content,
      })
      setFile(next); setContent(normalize(next.content)); setSaved(true)
    } catch (failure) { report(failure) }
    finally { setBusy(false) }
  }

  return <div className="stack service-config-editor">
    <form className="service-config-path" onSubmit={event => { event.preventDefault(); void savePath() }}>
      <label className="field-label">{uiText("配置文件路径")}
        <input className="input" value={path} maxLength={1024} disabled={disabled || busy}
          placeholder={uiText("例如 ./frps.toml 或目标节点上的绝对路径")} onChange={event => setPath(event.target.value)} />
      </label>
      <button type="submit" className="btn btn-secondary" disabled={disabled || busy || path.trim() === configured}>{uiText("保存路径")}</button>
    </form>
    {error && <Notice tone="amber">{error}</Notice>}
    {bindingChanged && <Notice tone="amber">{uiText("服务登记已更新，请重新读取后再保存。")}</Notice>}
    {loading && <Loading label={uiText("读取配置文件…")} />}
    {file && <label className="field-label service-config-content"><span>{file.path}</span>
      <textarea className="input" aria-label={uiText("配置文件内容")} value={content} spellCheck={false} readOnly={disabled || busy}
        onChange={event => { setContent(event.target.value); setSaved(false) }} />
    </label>}
    {configured && !loading && <div className="button-row service-config-actions">
      <button type="button" className="btn btn-secondary" disabled={busy} onClick={() => {
        if (!dirty || confirm(uiText("重新读取会放弃未保存的修改。继续？"))) setReadVersion(value => value + 1)
      }}><Icon name="refresh" size={15} />{uiText("重新读取")}</button>
      {file && <button type="button" className="btn btn-primary" disabled={disabled || busy || !dirty || bindingChanged || path.trim() !== configured}
        onClick={() => void saveContent()}>{uiText("保存配置")}</button>}
      {saved && <small role="status" className="muted">{uiText("已保存文件")}</small>}
    </div>}
  </div>
}

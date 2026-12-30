import { useState } from 'react'
import { api, ApiError } from './api'
import { useConsole } from './console-data'
import { uiText } from './i18n'
import { useUnsavedChanges } from './navigation-guard'
import type { Service } from './services'
import { Badge, Notice } from './ui'

type CommandService = Service & { command?: string; can_edit_command?: boolean; command_unverified?: boolean
  operations: Array<{ id: string; message?: string | null }> }
type Draft = { original: string; text: string; version: number }
type Intent = { action: string; error?: string; operation?: { id?: string; status: string; message?: string | null } }

export function StartupCommand({ target, service, disabled, setBusy, onSaved, intent }: {
  target: string; service: CommandService; disabled: boolean; setBusy: (value: boolean) => void
  onSaved: (version: number, start: boolean) => Promise<void>; intent?: Intent
}) {
  const { session, onUnauthorized } = useConsole()
  const [draft, setDraft] = useState<Draft>()
  const [error, setError] = useState('')
  const [starting, setStarting] = useState(false)
  const [saving, setSaving] = useState(false)
  const { observation, version, command = '' } = service
  const stopped = !observation.stale && !observation.pid && ['stopped', 'failed'].includes(observation.status)
  const canEdit = service.can_edit_command && version !== undefined
  const changed = !!draft && draft.original !== draft.text
  const conflict = !!draft && draft.version !== version
  const invalid = !draft?.text.trim() || draft.text.includes('\0') || new TextEncoder().encode(draft.text).length > 8192
  const blocked = disabled || saving || !canEdit || !stopped || conflict || invalid
  useUnsavedChanges(changed || saving)

  async function save(start: boolean) {
    if (!draft || blocked) return
    setSaving(true); setBusy(true); setError('')
    try {
      const saved = await api<{ version: number }>(`/peers/${encodeURIComponent(target)}/service-deployment/edit-command`, {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
        body: JSON.stringify({ service_id: service.id, version: draft.version, command: draft.text }),
        signal: AbortSignal.timeout(30_000),
      })
      setDraft(undefined); setStarting(start)
      await onSaved(saved.version, start)
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      setError(failure instanceof ApiError ? failure.message : uiText("未收到保存回执，请核对启动命令。"))
    } finally { setSaving(false); setBusy(false) }
  }

  const result = starting && intent?.action === 'start' ? intent.operation : undefined
  const message = result?.message || service.operations.find(op => op.id === result?.id)?.message
  return <section className="service-settings-command">
    {draft ? <>
      <label className="startup-editor">
        <strong>{uiText("启动命令")}</strong>
        <textarea className="input deploy-command" rows={Math.max(5, Math.min(14, draft.text.split('\n').length + 1))}
          autoFocus spellCheck={false} value={draft.text} maxLength={8192} readOnly={saving || !stopped || conflict}
          onChange={event => { setError(''); setDraft({ ...draft, text: event.target.value }) }} />
      </label>
      {(!stopped || conflict || invalid || error) && <Notice tone="amber">
        {!stopped ? uiText("请先停止程序，确认进程退出后再修改启动命令。") : conflict
          ? uiText("启动配置已变化，请刷新后重新编辑。") : invalid ? uiText("启动命令不能为空，最多 8 KiB。") : error}
      </Notice>}
      <div className="button-row startup-actions">
        <small className="muted">{uiText("保存后保持停止。首次启动失败时，自动恢复原命令。")}</small>
        <button type="button" className="btn btn-ghost btn-small" disabled={saving} onClick={() => setDraft(undefined)}>{uiText("取消")}</button>
        <button type="button" className="btn btn-secondary btn-small" disabled={blocked || !changed} onClick={() => void save(false)}>{uiText("保存")}</button>
        <button type="button" className="btn btn-primary btn-small" disabled={blocked || !changed && !service.command_unverified}
          onClick={() => void save(true)}>{uiText("保存并启动")}</button>
      </div>
    </> : <>
      {canEdit && <div className="button-row startup-tools">
        {service.command_unverified && <Badge tone="neutral">{uiText("待启动验证")}</Badge>}
        {!stopped && <small className="muted">{uiText("停止后可编辑")}</small>}
        <button type="button" className="btn btn-secondary btn-small" disabled={disabled || !stopped}
          aria-label={uiText("编辑启动命令")} onClick={() => {
            setStarting(false); setError(''); setDraft({ version, original: command, text: command })
          }}>{uiText("编辑")}</button>
      </div>}
      <details><summary>{uiText("启动命令")}</summary><pre className="command-block">{command}</pre></details>
      {result && <Notice tone={result.status === 'failed' || result.status === 'uncertain' ? 'amber' : ''}>
        {intent?.error || (result.status === 'succeeded' ? uiText("新启动命令已生效。")
          : result.status === 'failed' || result.status === 'uncertain'
            ? message?.startsWith('启动失败，已恢复原命令。') ? uiText("启动失败，已恢复原命令。") : message || uiText("请查看操作记录。")
            : uiText("正在验证启动命令…"))}
      </Notice>}
    </>}
  </section>
}

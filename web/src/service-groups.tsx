import { uiText } from './i18n'
import { useEffect, useState, type FormEvent } from 'react'
import { api, ApiError } from './api'
import { refreshConsole, useConsole } from './console-data'
import { workspace, workspaceError } from './workspace-api'
import { Icon, Modal, Notice, StateBadge } from './ui'
import { SearchPicker } from './search-picker'
import './service-groups.css'

export type GroupMember = { service_id: string; node_id?: string; name?: string; status_only: boolean }
type GroupOperation = { request_id: string; version: string; action: 'start' | 'stop'; status: string;
  completed: number; total: number; current_node_id?: string | null; current_service_id: string | null;
  reason?: string | null; can_resume?: boolean; progress_revision?: number }
export type ServiceGroup = { id: string; name: string; version: string; members: GroupMember[]; operation?: GroupOperation | null }
export type GroupTarget = { id: string; node: string; label: string; available: boolean; readable?: boolean; canEdit?: boolean;
  services: { id: string; name: string; actions: readonly string[] }[] }
export type GroveGroups = { configured: boolean; groups: ServiceGroup[]; superseded: string[] }

function memberKey(node: string, service: string) {
  return `${node}/${service}`
}

function groupError(error: unknown) {
  if (error instanceof ApiError) {
    if (error.code === 'BUSY') return uiText("此节点有整组操作正在执行，请等待回执。")
    if (error.code === 'CONFLICT') return /\p{Script=Han}/u.test(error.message) ? error.message : uiText("服务组或成员状态已变化，请刷新后重试。")
  }
  return workspaceError(error)
}

export function ServiceGroupEditor({ targets, initialTarget, group, shared = false, onClose }: {
  targets: GroupTarget[]; initialTarget: string; group?: ServiceGroup; shared?: boolean; onClose: () => void
}) {
  const { session, onUnauthorized } = useConsole()
  const [targetId, setTargetId] = useState(initialTarget)
  const [name, setName] = useState(group?.name || '')
  const [members, setMembers] = useState(group?.members || [])
  const [id] = useState(() => group?.id || crypto.randomUUID().replaceAll('-', ''))
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const target = targets.find(item => item.id === targetId)
  const canSave = shared || !!target?.available
  const sources = shared ? targets.filter(item => item.readable) : target ? [target] : []
  const candidates = sources.flatMap(item => item.services.map(service => ({ item, service,
    key: memberKey(item.node, service.id) }))).filter(({ key }) =>
      !members.some(member => memberKey(member.node_id ?? target?.node ?? '', member.service_id) === key))

  function add(key: string) {
    const candidate = candidates.find(item => item.key === key)
    if (!candidate) return
    const { item, service } = candidate
    setMembers([...members, { service_id: service.id, status_only: !service.actions.includes('start') || !service.actions.includes('stop'),
      ...(shared && { node_id: item.node, name: service.name }) }])
  }

  function move(index: number, offset: number) {
    const ordered = members.slice()
    const [member] = ordered.splice(index, 1)
    ordered.splice(index + offset, 0, member)
    setMembers(ordered)
  }

  async function save(event?: FormEvent, remove = false) {
    event?.preventDefault()
    if (busy || !canSave || (!remove && (!name.trim() || !members.length))) return
    if (remove && !confirm(uiText("解散「{0}」？组内服务会保留。", group?.name))) return
    setBusy(true)
    setError('')
    try {
      const body = remove ? { id, version: group?.version } : { id, version: group?.version ?? null, name, members }
      if (shared) await api('/grove/service-groups', { method: remove ? 'DELETE' : 'PUT', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token } })
      else if (target) await workspace(target.id, session, remove ? 'group-delete' : 'group-save', body)
      refreshConsole()
      onClose()
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      else setError(groupError(failure))
    } finally { setBusy(false) }
  }

  return <Modal title={group ? uiText("编辑服务组") : uiText("新建服务组")} onClose={() => { if (!busy) onClose() }} dismissOnEscape={!busy}>
    <form className="stack service-group-form" onSubmit={event => void save(event)}>
      {error && <Notice tone="amber">{error}</Notice>}
      <div className="service-group-fields">
        {!shared && <label className="field-label">{uiText("所属节点")}<select className="input" value={targetId} disabled={!!group || busy} onChange={event => {
          setTargetId(event.target.value)
          setMembers([])
        }}>{targets.map(item => <option key={item.id} value={item.id}>{item.label}</option>)}</select></label>}
        <label className="field-label">{uiText("组名称")}<input className="input" required maxLength={80} value={name} disabled={busy}
          placeholder={uiText("输入服务组名称")} onChange={event => setName(event.target.value)} /></label>
      </div>
      {!shared && target && !target.available && <Notice tone="amber">{uiText("此节点的服务组暂时不可用。请核对节点连接和版本。")}</Notice>}
      {members.length > 0 && <div>
        <strong>{uiText("启动顺序")}</strong>
        <p className="muted tiny">{uiText("从上往下启动，前一项就绪后才继续。停止按相反顺序执行，状态成员会跳过。")}</p>
        <ol className="service-group-order">{members.map((member, index) => {
          const owner = shared ? targets.find(item => item.node === member.node_id) : target
          const service = owner?.services.find(item => item.id === member.service_id)
          const label = service?.name || member.name || uiText("服务目录暂不可用")
          return <li key={memberKey(member.node_id ?? owner?.node ?? '', member.service_id)}>
            <span className="service-group-member-name">{label}{shared && owner && <small className="table-secondary">{owner.label}</small>}</span>
            <label className="service-group-observe"><input type="checkbox" checked={member.status_only}
              disabled={busy || (!service?.actions.includes('start') && member.status_only)}
              onChange={event => setMembers(members.map(item => item === member
                ? { ...item, status_only: event.target.checked } : item))} />{uiText("仅显示状态")}</label>
            <div className="service-group-move">
              <button type="button" className="icon-button" title={uiText("上移")} aria-label={uiText("上移 {0}", label)} disabled={busy || index === 0}
                onClick={() => move(index, -1)}><Icon name="chevron-down" size={15} className="service-group-up" /></button>
              <button type="button" className="icon-button" title={uiText("下移")} aria-label={uiText("下移 {0}", label)} disabled={busy || index === members.length - 1}
                onClick={() => move(index, 1)}><Icon name="chevron-down" size={15} /></button>
              <button type="button" className="icon-button" title={uiText("从组中移除")} aria-label={uiText("从组中移除 {0}", label)} disabled={busy}
                onClick={() => setMembers(members.filter(item => item !== member))}><Icon name="x" size={15} /></button>
            </div>
          </li>
        })}</ol>
      </div>}
      <SearchPicker label={uiText("添加已登记服务")} value="" disabled={busy || !canSave || !candidates.length}
        placeholder={candidates.length ? uiText("选择服务") : uiText("没有更多可选服务")}
        search={shared ? uiText("搜索服务或所属节点…") : uiText("搜索服务")} empty={uiText("没有匹配的服务")}
        options={candidates.map(({ item, service, key }) => ({ target: key, name: service.name, detail: shared ? item.label : undefined }))}
        onSelect={add} />
      <div className="modal-actions">
        {group && <button type="button" className="btn btn-secondary service-group-delete" disabled={busy || !canSave}
          onClick={() => void save(undefined, true)}>{uiText("解散服务组")}</button>}
        <button type="button" className="btn btn-secondary" disabled={busy} onClick={onClose}>{uiText("取消")}</button>
        <button type="submit" className="btn btn-primary" disabled={busy || !canSave || !name.trim() || !members.length}>
          {busy ? uiText("保存中…") : uiText("保存服务组")}</button>
      </div>
    </form>
  </Modal>
}

export function ServiceGroupActions({ group, target, shared = false, onEdit }: { group: ServiceGroup; target: GroupTarget; shared?: boolean; onEdit: () => void }) {
  const { session, onUnauthorized, listedNodes } = useConsole()
  const [accepted, setAccepted] = useState<GroupOperation>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  useEffect(() => {
    if (accepted && (group.version !== accepted.version || (group.operation?.request_id === accepted.request_id
        && (group.operation.progress_revision ?? 0) >= (accepted.progress_revision ?? 0)))) setAccepted(undefined)
  }, [accepted, group.operation, group.version])
  const operation = accepted ?? group.operation
  const current = operation?.version === group.version ? operation : undefined
  const blocked = !target.available || busy || current?.status === 'running'
  const canControl = group.members.some(member => !member.status_only)
  const canResume = shared && current?.status === 'paused' && current.can_resume
  const currentMember = group.members.find(member => member.service_id === current?.current_service_id
    && (!shared || member.node_id === current.current_node_id))
  const memberName = currentMember?.name || target.services.find(service => service.id === current?.current_service_id)?.name
  const currentNode = current?.current_node_id && listedNodes.find(node => node.id === current.current_node_id)?.name
  const reason = current?.reason === 'SERVICE_NOT_READY' ? uiText("成员未就绪，已停止后续操作")
    : current?.reason === 'PANEL_RESTARTED' ? uiText("面板重启，请核对组内服务状态")
    : current?.status === 'failed' ? uiText("该成员操作失败，已停止后续操作")
    : current?.status === 'uncertain' ? uiText("回执待确认，请核对组内服务状态") : undefined
  const pausedReason = current?.status === 'paused' && (['OFFLINE', 'NO_ROUTE', 'ROUTE_LOST', 'TIMEOUT'].includes(current.reason ?? '') ? uiText("等待节点恢复连接")
    : current.reason === 'DENIED' || current.reason === 'GROVE_USER_AUTHORIZATION_REQUIRED' ? uiText("目标节点的服务操作权限暂不可用")
    : current.reason === 'NOT_FOUND' ? uiText("服务已取消登记或节点已移出 Grove")
    : current.reason === 'OPERATION_UNCONFIRMED' ? uiText("等待确认成员回执")
    : current.reason === 'CONFLICT' ? uiText("服务或服务组已变化")
    : reason ?? uiText("成员操作未完成"))

  async function run(action: 'start' | 'stop', resume = false) {
    const label = action === 'start' ? uiText("启动") : uiText("停止")
    if (blocked || (!resume && !confirm(`${label}「${group.name}」？`))) return
    setBusy(true)
    setError('')
    try {
      const body = { id: group.id, version: group.version, action,
        request_id: resume ? current?.request_id : crypto.randomUUID().replaceAll('-', '') }
      setAccepted(shared ? await api<GroupOperation>('/grove/service-groups/run', { method: 'POST',
        body: JSON.stringify({ ...body, resume }),
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token } })
        : await workspace<GroupOperation>(target.id, session, 'group-run', body))
      refreshConsole()
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      else setError(groupError(failure))
    } finally { setBusy(false) }
  }

  return <div className="service-group-actions">
    <div className="service-action-icons">
      <button type="button" className="icon-button" disabled={blocked || !canControl || (canResume && current.action === 'start')} title={uiText("启动整组")}
        aria-label={uiText("启动整组 {0}", group.name)} onClick={() => void run('start')}><Icon name="play" size={16} /></button>
      <button type="button" className="icon-button service-action-stop" disabled={blocked || !canControl || (canResume && current.action === 'stop')} title={uiText("停止整组")}
        aria-label={uiText("停止整组 {0}", group.name)} onClick={() => void run('stop')}><Icon name="stop" size={16} /></button>
      {canResume && <button type="button" className="icon-button"
        disabled={blocked} title={uiText("继续未完成步骤")} aria-label={uiText("继续 {0}", group.name)}
        onClick={() => void run(current.action, true)}><Icon name="refresh" size={16} /></button>}
      <button type="button" className="icon-button" disabled={blocked || target.canEdit === false} title={target.canEdit === false ? uiText("编辑服务组需要远程服务管理授权") : uiText("编辑服务组")}
        aria-label={uiText("编辑服务组 {0}", group.name)} onClick={onEdit}><Icon name="settings" size={16} /></button>
    </div>
    {current && <span className="service-group-progress" role="status"><StateBadge state={current.status} />
      {current.completed}/{current.total}{currentNode && ` · ${currentNode}`}{memberName && ` · ${memberName}`}{(pausedReason || reason) && ` · ${pausedReason || reason}`}</span>}
    {error && <span className="service-group-progress" role="alert">{error}</span>}
  </div>
}

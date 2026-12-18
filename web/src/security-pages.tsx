import { uiText } from './i18n'
import { useState, type FormEvent } from 'react'
import { ApiError, api, type Session, usePoll } from './api'
import { useConsole } from './console-data'
import { MeshOperations, type MeshService } from './mesh-operations'
import { LocalOperationHistory, OperationHistory, SavedRemoteOperation } from './operation-history'
import { Badge, CopyValue, EmptyState, Icon, Modal, Notice, PageHeading, Panel, Tabs } from './ui'
import { GroveCard } from './grove-auth'
import { savedRemoteOperationTarget } from './grove-navigation'

export function OperationsPage({ section }: { section?: string }) {
  const { admin } = useConsole()
  const receipt = admin && savedRemoteOperationTarget(location.hash)
  if (receipt) return <SavedRemoteOperation key={location.hash} {...receipt} />
  const tab = !admin || section === 'approvals' ? 'approvals' : section === 'local' ? 'local' : 'history'
  return <><PageHeading eyebrow="OPERATIONS / APPROVALS" title={uiText("操作与审批")} description={admin
    ? uiText("查看本机和远程服务的操作结果，或为受保护的服务申请独立签名审批。") : uiText("为获准操作的服务申请独立签名审批，并查询执行回执。")} />
    {admin && <Tabs label={uiText("操作与审批")} current={tab} onChange={(value) => {
      location.hash = value === 'history' ? '#/operations' : `#/operations/${value}`
    }} items={[{ id: 'history', label: uiText("远程操作记录"), icon: 'activity' }, { id: 'local', label: uiText("本机操作记录"), icon: 'clock' },
      { id: 'approvals', label: uiText("独立签名审批"), icon: 'shield-check' }]} />}
    {tab === 'history' ? <OperationHistory filter={section === 'pending' || section === 'review' ? section : 'recent'} />
      : tab === 'local' ? <LocalOperationHistory /> : <MeshOperations />}
  </>
}

export function AccessPage({ onFactors, expectedJoinNode }: { onFactors: () => void; expectedJoinNode?: string }) {
  const { session, admin, local, onUnauthorized, groveDetails, groveError, directoryCurrent } = useConsole()
  const { data, error } = usePoll<MeshService[]>('/mesh/services', onUnauthorized)
  const factor = usePoll<{ eligible: boolean; grove_totp?: boolean }>('/auth/first-factor', onUnauthorized)
  const password = usePoll<{ available: boolean }>(session.grove ? '/auth/grove/password' : null, onUnauthorized)
  const [showPassword, setShowPassword] = useState(false)
  const [query, setQuery] = useState('')
  const joinTargetMatches = !local.error && local.data?.node_id === expectedJoinNode
  const visible = data?.filter((entry) => `${entry.name} ${entry.node_id}`.toLowerCase().includes(query.toLowerCase()))
    .map((entry) => ({ ...entry, stale: entry.stale || !!error }))
  return <><PageHeading eyebrow="SECURITY / IDENTITY" title={uiText("用户与授权")} description={uiText("本机登录身份和跨节点操作授权各司其职，每项权限都有明确的边界。")} />
    <div className="columns-2"><Panel title={uiText("我的本机身份")}><div className="identity-profile"><span className="avatar-circle">{session.username.slice(0, 1).toUpperCase()}</span><div><strong>{session.display_name || session.username}</strong><p>{admin ? uiText("节点管理员") : uiText("远程操作员")}</p></div><Badge tone="sage">{uiText("当前账户")}</Badge></div><dl className="facts"><div><dt>{uiText("本机角色")}</dt><dd>{admin ? uiText("管理本机与节点配置") : uiText("操作授权的远程服务")}</dd></div><div><dt>{uiText("所属节点")}</dt><dd>{local.data ? <CopyValue value={local.data.node_id} short /> : uiText("读取中…")}</dd></div><div><dt>{uiText("登录会话")}</dt><dd><a className="text-link" href="#/sessions">{uiText("查看我的会话")}<Icon name="arrow-right" size={14} /></a></dd></div></dl></Panel>
      <Panel title={uiText("验证器与恢复")}><span className="security-symbol"><Icon name="shield-check" size={28} /></span><h3>{uiText("让访问始终掌握在你手中")}</h3><p className="muted">{factor.data?.grove_totp ? uiText("用已有 Passkey 登录后，可为 Grove 成员侧登录添加动态验证码。") : factor.data?.eligible ? uiText("首次登记可直接在网页扫码或创建 Passkey。完成后保存恢复码。") : uiText("登记 Passkey 或动态验证码验证器，并离线保存恢复码。更换已有验证器需要近期身份验证与本机登记令牌。")}</p>{session.grove ? password.data?.available ? <button className="btn btn-secondary" onClick={() => setShowPassword(true)}><Icon name="key" size={16} />{uiText("修改 Grove 密码")}</button> : <span className="muted">{uiText("请在下方的 Grove 身份节点管理验证器。")}</span> : <button className="btn btn-secondary" onClick={onFactors}><Icon name="key" size={16} />{factor.data?.grove_totp ? uiText("为 Grove 添加动态验证码") : factor.data?.eligible ? uiText("设置登录验证") : uiText("更换或添加验证器")}</button>}</Panel></div>
    {showPassword && <GrovePasswordDialog session={session} onClose={() => setShowPassword(false)} onUnauthorized={onUnauthorized} />}
    {expectedJoinNode && !admin ? <Notice tone="amber">{uiText("请用目标机的本机管理员账号登录后继续加入 Grove。")}</Notice>
      : expectedJoinNode && !joinTargetMatches && <Notice tone="amber">
        {local.error ? uiText("暂时无法核对播种回执中的节点身份。")
          : local.data ? uiText("当前面板与播种回执中的 Node ID 不同。请回到播种页核对目标。") : uiText("正在核对播种回执中的节点身份…")}
      </Notice>}
    {admin && (!expectedJoinNode || joinTargetMatches) && <GroveCard key={expectedJoinNode || 'access'} openJoin={!!expectedJoinNode}
      session={session} data={groveDetails} error={groveError}
      directoryCurrent={directoryCurrent}
      onUnauthorized={onUnauthorized} />}
    <Panel title={uiText("我获准操作的远程服务")} action={<a href="#/operations/approvals" className="panel-link">{uiText("进入独立签名审批")}<Icon name="arrow-up-right" size={14} /></a>}>
      <label className="search-box"><Icon name="search" size={16} /><input aria-label={uiText("搜索授权服务")} placeholder={uiText("搜索服务或节点…")} value={query} onChange={(e) => setQuery(e.target.value)} /></label>
      {error && <Notice tone="amber">{error}</Notice>}{visible?.length ? <div className="table-wrap"><table className="data-table"><thead><tr><th>{uiText("服务")}</th><th>{uiText("目标节点")}</th><th>{uiText("允许操作")}</th><th>{uiText("授权状态")}</th></tr></thead><tbody>{visible.map((entry) => <tr key={`${entry.node_id}/${entry.service_id}`}><td><strong>{entry.name}</strong></td><td><CopyValue value={entry.node_id} short /></td><td>{entry.actions.map((action) => ({ start: uiText("启动"), stop: uiText("停止"), restart: uiText("重启") }[action])).join('、') || uiText("仅历史回执")}</td><td><Badge tone={entry.stale ? 'amber' : 'green'}>{entry.stale ? uiText("等待状态恢复") : entry.actions.length ? uiText("可申请批准") : uiText("只读记录")}</Badge></td></tr>)}</tbody></table></div> : <EmptyState icon="shield" title={data ? uiText("暂无匹配的远程授权") : uiText("正在读取授权范围")}>{uiText("由独立授权方签发策略，并将本机账户绑定到对应的集群用户后，授权服务会显示在这里。")}</EmptyState>}
    </Panel>
    {admin && <Notice icon="terminal" title={uiText("本机账号管理")}>{uiText("添加账号、调整角色或恢复丢失的验证器，需要在当前节点终端以运行账号完成。你的本机管理员角色不会自动转换为其他节点的操作权限。")}</Notice>}
  </>
}

export function GrovePasswordDialog({ session, onClose, onUnauthorized }: { session: Session; onClose: () => void; onUnauthorized: () => void }) {
  const [pending, setPending] = useState(false)
  const [message, setMessage] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    const current = fields.get('current')
    const replacement = fields.get('replacement')
    if (replacement !== fields.get('confirmation')) { setMessage(uiText("两次输入的新密码不一致。")); return }
    setPending(true); setMessage('')
    try {
      await api('/auth/grove/password', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
        body: JSON.stringify({ current_password: current, new_password: replacement }) })
      location.hash = '#/signin'
      onUnauthorized()
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) onUnauthorized()
      else setMessage(error instanceof ApiError && error.code === 'REAUTHENTICATION_REQUIRED' ? uiText("请用当前 Grove 密码和验证码重新登录，再修改密码。")
        : error instanceof ApiError && error.status === 403 ? uiText("请核对当前密码和登录状态。") : uiText("无法修改密码，请使用至少 12 个字符且不同的新密码。"))
    } finally { setPending(false) }
  }

  return <Modal title={uiText("修改 Grove 密码")} onClose={() => { if (!pending) onClose() }}>
    <form className="auth-form" onSubmit={event => void submit(event)}>
      <p>{uiText("保存后本机旧会话会退出，其他成员同步后也会要求重新登录。")}</p>
      <label className="field-label">{uiText("当前密码")}<input className="input" name="current" type="password" autoComplete="current-password" required maxLength={256} /></label>
      <label className="field-label">{uiText("新密码")}<input className="input" name="replacement" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
      <label className="field-label">{uiText("确认新密码")}<input className="input" name="confirmation" type="password" autoComplete="new-password" required minLength={12} maxLength={256} /></label>
      {message && <p className="error" role="alert">{message}</p>}
      <button className="btn btn-primary" disabled={pending}>{pending ? uiText("正在保存…") : uiText("保存新密码")}</button>
    </form>
  </Modal>
}

import { useState, type FormEvent } from 'react'
import { api, ApiError, usePoll } from './api'
import { useConsole } from './console-data'
import { Badge, Notice, shortId } from './ui'
import { localServiceHref, remoteServiceHref } from './grove-navigation'
import { withReturn } from './workspace-api'
import './grove-retirement.css'

type Plan = { name: string; target: string; review: string; passed: boolean; rows: {
  node: string; voting: boolean; selected: boolean; services: number | null; blockers: string[]
  handoffs: { id: string; name: string }[]
}[] }
type Status = { phase: string; id?: string; target?: string; remaining?: number; missing?: string[] }
const outcome: Record<string, string> = {
  done: '退役已提交。各节点退出后在本机卸载，清理结果见原状态目录的 retirement-history.sqlite3。', cancelled: '计划已撤销。', expired: '等待超时，计划已失效。',
  aborted: '最终核对未通过，已中止计划。', unconfirmed: '部分结果尚未核实，请先检查对应机器。'
}

export function GroveRetirement() {
  const { session, onUnauthorized, listedNodes, local, grove } = useConsole()
  const [expanded, expand] = useState(false)
  const [target, select] = useState('')
  const [plan, review] = useState<Plan>()
  const [busy, pending] = useState(false)
  const [error, warn] = useState('')
  const [accepted, update] = useState<{ data: Status; at: number }>()
  const allowed = !!grove.data?.realm && session.grove && session.role === 'node_admin'
  const path = '/grove/retirement'
  const poll = usePoll<Status>(allowed ? path : null, onUnauthorized, expanded ? 1000 : 5000)
  const job = accepted && accepted.at >= (poll.requestedAt ?? 0) ? accepted.data : poll.data
  if (!allowed) return null
  const name = (id: string) => listedNodes.find(n => n.id === id)?.name || shortId(id)
  const active = job?.phase === 'cooling' || job?.phase === 'checking'
  const action = target === 'all' ? '凋萎' : '退役'
  async function send(event?: FormEvent<HTMLFormElement>, cancel = false) {
    event?.preventDefault()
    if (busy) return
    const form = event?.currentTarget
    const body = cancel ? { id: job?.id } : form ? {
      target, review: plan?.review, cleanup: 'uninstall-panel-v1', ...Object.fromEntries(new FormData(form))
    } : { target }
    form?.reset()
    pending(true); warn('')
    try {
      const options = { method: 'POST', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token } }
      if (!form && !cancel) review(await api<Plan>(path + '/preview', options))
      else {
        const data = await api<Status>(path + (cancel ? '/cancel' : '/begin'), options)
        update({ data, at: performance.now() }); review(undefined); select('')
      }
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) onUnauthorized()
      warn(e instanceof ApiError ? e.message : '未收到面板回执，请先核对任务状态。')
      if (form) review(undefined)
    } finally { pending(false) }
  }
  return <section className="retire">
    <button type="button" className="retire-toggle" onClick={() => expand(!expanded)} aria-expanded={expanded || active}>
      <strong>节点退役与 Grove 凋萎</strong><span>{active ? '任务进行中' : expanded ? '收起' : '展开'}</span>
    </button>
    {(expanded || active) && <div className="retire-content">
      {error && <Notice tone="amber">{error}</Notice>}
      {poll.error && <Notice tone="amber">{poll.errorStatus === 410 ? '本面板已退役。' : '面板未响应，当前进度待核实。'}</Notice>}
      {active ? <div className="retire-bar" role="status">
        <strong>{job.target === 'all' ? '整个 Grove 即将凋萎' : '即将退役 · ' + name(job.target || '')}</strong>
        {job.phase === 'cooling' ? <><span>还可撤销 {job.remaining} 秒</span>
          <button className="btn btn-primary" disabled={busy} onClick={() => void send(undefined, true)}>撤销计划</button></>
          : <span>正在核对全部节点的最终回执</span>}
      </div> : <>
        {job && outcome[job.phase] && <div role="status">{outcome[job.phase]} {job.missing?.map(name).join('、')}</div>}
        <div className="retire-bar"><label>操作范围
          <select className="input" value={target} disabled={busy} onChange={e => {
            select(e.target.value); review(undefined); warn('')
          }}>
            <option value="">请选择</option>
            <optgroup label="退役单个节点">{listedNodes.filter(n => n.id !== local.data?.node_id).map(n =>
              <option key={n.id} value={n.id}>{n.name} · {shortId(n.id)}</option>)}</optgroup>
            <option value="all">凋萎本 Grove</option>
          </select></label>
          <button type="button" className="btn btn-secondary" disabled={busy || !target || !!poll.error}
            onClick={() => void send()}>{busy ? '正在核对…' : '检查影响范围'}</button></div>
        {target && <p className="muted">将卸载{target === 'all' ? '本 Grove 所有成员的' : '所选节点的'}原生面板，嫁接的 Grove 不受影响。清除账号、会话、节点密钥和缓存。保留业务代码、配置、容器、数据卷、备份和审计记录。无法确认归属的文件会保留。{target !== 'all' && '如需退役本机，请从其他成员面板发起。'}</p>}
        {plan && <><div className="retire-list">{plan.rows.map(row => <div key={row.node}>
          <strong>{name(row.node)} {row.voting && <Badge>投票</Badge>}</strong>
          <span>{row.selected ? '退役' : '保留'} · {row.services === null ? '未核实' : row.services + ' 项服务'}</span>
          <span className={row.blockers.length ? 'retire-block' : 'muted'}>{row.blockers.join(' · ') || '就绪'}
            {row.handoffs.map(item => <a className="text-link" key={item.id}
              href={withReturn(row.node === local.data?.node_id ? localServiceHref(item.id, 'access') : remoteServiceHref(row.node, item.id))}>
              {item.name} ↗</a>)}
          </span>
        </div>)}</div>
        {plan.passed ? <form autoComplete="off" onSubmit={e => void send(e)}>
          <p>核对 <strong>{plan.rows.filter(row => row.selected).length}</strong> 台目标。投票多数验证通过后进入 60 秒倒计时，任一 Grove 管理员可在平台维护中撤销。</p>
          <div className="retire-bar">
            <label>输入 Grove 全名「{plan.name}」<input className="input" name="confirmation" required maxLength={128}/></label>
            <label>{session.display_name || session.username} 的密码<input className="input" name="password" type="password" required maxLength={256} autoComplete="current-password"/></label>
            <label>动态验证码<input className="input" name="code" autoComplete="one-time-code" inputMode="numeric" required maxLength={6} pattern="[0-9]{6}"/></label>
            <button className="btn btn-danger" disabled={busy || !!poll.error}>开始{action}倒计时</button></div>
        </form> : <Notice tone="amber">请先处理清单中的问题，再重新检查。未向离线节点下发任务。</Notice>}</>}
      </>}
    </div>}
  </section>
}

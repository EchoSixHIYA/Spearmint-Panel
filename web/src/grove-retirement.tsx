import { term, uiText } from './i18n'
import { useState, type FormEvent } from 'react'
import { api, ApiError, usePoll } from './api'
import { useConsole } from './console-data'
import { Badge, Icon, Loading, Notice, PageHeading, shortId } from './ui'
import { localServiceHref, remoteServiceHref } from './grove-navigation'
import { withReturn } from './workspace-api'
import './grove-retirement.css'

type Plan = { name: string; target: string; review: string; passed: boolean; rows: {
  node: string; voting: boolean; selected: boolean; services: number | null; blockers: string[]
  handoffs: { id: string; name: string }[]
}[] }
type Status = { phase: string; id?: string; target?: string; remaining?: number; missing?: string[] }
const outcome: Record<string, string> = {
  get done() { return uiText("退役已提交。各节点退出后在本机卸载，清理结果见原状态目录的 retirement-history.sqlite3。") }, get cancelled() { return uiText("计划已撤销。") }, get expired() { return uiText("等待超时，计划已失效。") },
  get aborted() { return uiText("最终核对未通过，已中止计划。") }, get unconfirmed() { return uiText("部分结果尚未核实，请先检查对应机器。") }
}

export function RetirementPage() {
  const { grove, session } = useConsole()
  const heading = <PageHeading eyebrow="MANAGEMENT / RETIREMENT" title={term('nav.retirement')}
    description={uiText("选择操作范围，先核对服务交接和投票条件。")} />
  if (!session.grove || session.role !== 'node_admin') {
    return <>{heading}<Notice tone="amber">{uiText("请使用 Grove 管理员账号登录。")}</Notice></>
  }
  if (!grove.data?.realm) {
    return <>{heading}{grove.error || grove.data
      ? <Notice tone="amber">{uiText("暂时无法确认本集群信息，请检查连接。")}</Notice>
      : <Loading />}</>
  }
  return <>{heading}<GroveRetirement key={grove.data.realm.id} /></>
}

function GroveRetirement() {
  const { session, onUnauthorized, memberNodes, local } = useConsole()
  const members = memberNodes ?? []
  const [target, select] = useState('')
  const [plan, review] = useState<Plan>()
  const [busy, pending] = useState(false)
  const [error, warn] = useState('')
  const [accepted, update] = useState<{ data: Status; at: number }>()
  const path = '/grove/retirement'
  const poll = usePoll<Status>(path, onUnauthorized, 1000)
  const job = accepted && accepted.at >= (poll.requestedAt ?? 0) ? accepted.data : poll.data
  const name = (id: string) => members.find(n => n.id === id)?.name || shortId(id)
  const active = job?.phase === 'cooling' || job?.phase === 'checking'
  function changeTarget(value: string) {
    select(value)
    review(undefined)
    warn('')
  }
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
      warn(e instanceof ApiError ? e.message : uiText("未收到面板回执，请先核对任务状态。"))
      if (form) review(undefined)
    } finally { pending(false) }
  }
  return <section className="retire">
    <div className="retire-content">
      {error && <Notice tone="amber">{error}</Notice>}
      {poll.error && <Notice tone="amber">{poll.errorStatus === 410 ? uiText("本面板已退役。") : uiText("面板未响应，当前进度待核实。")}</Notice>}
      {active ? <div className="retire-bar" role="status">
        <strong>{job.target === 'all' ? uiText("整个 Grove 即将凋萎") : uiText("即将退役 ·") + " " + name(job.target || '')}</strong>
        {job.phase === 'cooling' ? <><span>{uiText("还可撤销")} {job.remaining} {uiText("秒")}</span>
          <button className="btn btn-primary" disabled={busy} onClick={() => void send(undefined, true)}>{uiText("撤销计划")}</button></>
          : <span>{uiText("正在核对全部节点的最终回执")}</span>}
      </div> : <>
        {job && outcome[job.phase] && <div role="status">{outcome[job.phase]} {job.missing?.map(name).join('、')}</div>}
        <fieldset className="retire-scope" disabled={busy}>
          <legend>{uiText("操作范围")}</legend>
          <label><input type="radio" name="scope" checked={target !== 'all'} onChange={() => changeTarget('')} />
            {uiText("退役单个节点")}</label>
          <label className="retire-all"><input type="radio" name="scope" checked={target === 'all'} onChange={() => changeTarget('all')} />
            {uiText("解散集群")}</label>
        </fieldset>
        <div className="retire-bar">
          {target === 'all' ? <strong className="retire-block"><Icon name="alert-triangle" size={16} /> {uiText("将卸载本集群所有成员的原生面板。")}</strong>
            : <label>{uiText("目标节点")}
              <select className="input" value={target} disabled={busy || !local.data || !memberNodes} onChange={e => changeTarget(e.target.value)}>
                <option value="">{uiText("请选择")}</option>
                {members.filter(n => !n.local && n.id !== local.data?.node_id).map(n =>
                  <option key={n.id} value={n.id}>{n.name} · {shortId(n.id)}</option>)}
              </select></label>}
          <button type="button" className="btn btn-secondary" disabled={busy || !target || !!poll.error}
            onClick={() => void send()}>{busy ? uiText("正在核对…") : uiText("检查影响范围")}</button>
        </div>
        {target !== 'all' && <p className="muted">{target && uiText("将卸载所选节点的原生面板。")} {uiText("如需退役本机，请从其他成员面板发起。")}</p>}
        <p className="muted">{uiText("互联集群不受影响。清除账号、会话、节点密钥和缓存。保留业务代码、配置、容器、数据卷、备份和审计记录。无法确认归属的文件会保留。")}</p>
        {plan && <><div className="retire-list">{plan.rows.map(row => <div key={row.node}>
          <strong>{name(row.node)} {row.voting && <Badge>{uiText("投票")}</Badge>}</strong>
          <span>{row.selected ? uiText("退役") : uiText("保留")} · {row.services === null ? uiText("未核实") : row.services + " " + uiText("项服务")}</span>
          <span className={row.blockers.length ? 'retire-block' : 'muted'}>{row.blockers.join(' · ') || uiText("就绪")}
            {row.handoffs.map(item => <a className="text-link" key={item.id}
              href={withReturn(row.node === local.data?.node_id ? localServiceHref(item.id, 'access') : remoteServiceHref(row.node, item.id))}>
              {item.name} ↗</a>)}
          </span>
        </div>)}</div>
        {plan.passed ? <form autoComplete="off" onSubmit={e => void send(e)}>
          <p>{uiText("核对")} <strong>{plan.rows.filter(row => row.selected).length}</strong> {uiText("台目标。投票多数验证通过后进入 60 秒倒计时，任一 Grove 管理员可在此页面撤销。")}</p>
          <div className="retire-bar">
            <strong>{target === 'all' ? uiText("确认解散集群？") : uiText("退役节点")}</strong>
            <label>{uiText("输入集群全名「{0}」", plan.name)}<input className="input" name="confirmation" required maxLength={128}/></label>
            <label>{uiText("账号 {0} 的密码", session.display_name || session.username)}<input className="input" name="password" type="password" required maxLength={256} autoComplete="current-password"/></label>
            <label>{uiText("动态验证码")}<input className="input" name="code" autoComplete="one-time-code" inputMode="numeric" required maxLength={6} pattern="[0-9]{6}"/></label>
            <button className="btn btn-danger" disabled={busy || !!poll.error}>{target === 'all' ? uiText("开始解散集群倒计时") : uiText("开始退役节点倒计时")}</button></div>
        </form> : <Notice tone="amber">{uiText("请先处理清单中的问题，再重新检查。未向离线节点下发任务。")}</Notice>}</>}
      </>}
    </div>
  </section>
}

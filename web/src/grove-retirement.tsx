import { term, uiText } from './i18n'
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { api, ApiError, usePoll } from './api'
import { useConsole } from './console-data'
import { Badge, Icon, Loading, Notice, PageHeading, nodeConnectionLabel, shortId } from './ui'
import { localServiceHref, remoteServiceHref } from './grove-navigation'
import { nodeIcon } from './node-types'
import { withReturn } from './workspace-api'
import { currentRetirementMembers, matchesRetirementTarget, type RetirementReview as Plan } from './retirement-review'
import './grove-retirement.css'

type Status = { phase: string; id?: string; source?: string; target?: string; remaining?: number; missing?: string[] }
const outcome: Record<string, string> = {
  get done() { return uiText("退役已提交。各节点退出后在本机卸载，清理结果见原状态目录的 retirement-history.sqlite3。") }, get cancelled() { return uiText("计划已撤销。") }, get expired() { return uiText("等待超时，计划已失效。") },
  get aborted() { return uiText("最终核对未通过，已中止计划。") }, get unconfirmed() { return uiText("部分结果尚未核实，请先检查对应机器。") }
}

export function RetirementPage() {
  const { grove, session } = useConsole()
  const heading = <PageHeading eyebrow="MANAGEMENT / RETIREMENT" title={term('nav.retirement')}
    description={uiText("检查影响范围不会卸载面板。检查通过后仍需验证身份。")} />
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

// Decorative artwork only. The actual scope and member count come from the directory.
function ToolArt({ whole = false }: { whole?: boolean }) {
  return <svg className="retire-art" viewBox="0 0 224 128" fill="none" aria-hidden="true">
    <circle cx="134" cy="86" r="75" fill="currentColor" opacity=".07" />
    <circle cx="134" cy="86" r="85" stroke="currentColor" strokeDasharray="2 6" opacity=".28" />
    <path d="M7 112Q40 98 76 104T148 97Q194 78 224 93V128H0Z" fill="currentColor" opacity=".09" />
    <path d="M13 124Q82 93 154 109T224 101V128H0Z" fill="currentColor" opacity=".13" />
    <circle cx="61" cy="53" r="3" fill="currentColor" opacity=".42" />
    <path d="M182 31v10m-5-5h10M46 77v7m-3.5-3.5h7" stroke="currentColor" strokeWidth="1.7" strokeLinecap="round" opacity=".52" />
    {whole ? <g stroke="#884834" strokeWidth="2.3" strokeLinejoin="round" strokeLinecap="round">
      <path d="M117 79 88 27Q86 23 81 26L49 72l6 5 30-34 22 42Z" fill="#efb66e" />
      <path d="m82 36-20 27m32-11 12 22" stroke="#fff3d7" strokeWidth="3" />
      <path d="M55 70 43 86q-4 11 10 13l22-1-11-6Z" fill="#a66442" />
      <path d="m52 82 9 11 5 1" stroke="#eab580" />
      <circle cx="86" cy="32" r="3.2" fill="#fcdb9d" />
      <path d="M116 76V57l10-17h28v36" fill="#f8c682" />
      <path d="m122 64 8-18h17v18Z" fill="#5a6b62" />
      <path d="m135 48-6 13m13-13-6 13" stroke="#b7d2c0" />
      <rect x="103" y="69" width="76" height="22" rx="6" fill="#eaa05d" />
      <path d="M155 69V55h15q8 0 8 8v8M116 91h47v6h-47Z" fill="#bd6f45" />
      <path d="M112 74h32m13 2v7m6-7v7m6-7v7" />
      <rect x="96" y="95" width="86" height="17" rx="8.5" fill="#70584a" />
      {[106,122,138,154,170].map(x => <circle key={x} cx={x} cy="103.5" r="4.5" fill="#efc595" stroke="#493f35" />)}
      <path d="M23 111h55m115 0h19" opacity=".42" />
    </g> : <g stroke="#215d49" strokeWidth="2.4" strokeLinejoin="round" strokeLinecap="round">
      <g transform="rotate(31 129 66)">
        <path d="M125 23h8v62h-8Z" fill="#e6b975" />
        <path d="M115 6h28v8q0 15-14 15t-14-15Z" fill="#6db192" />
        <path d="M121 12h16v3a8 8 0 0 1-16 0Z" fill="#f4faf3" />
        <path d="M109 76h40v17q0 17-20 27-20-10-20-27Z" fill="#89bda6" />
        <path d="M129 83v32q16-10 16-22V80h-16" fill="#467d68" stroke="none" />
        <path d="M123 68h12v14l-6 13-6-13Z" fill="#e2efe2" />
        <path d="M115 83v11q0 7 7 13" stroke="#d8eedc" />
      </g>
      <path d="M32 113q37-9 60-3 21-19 46-6 17-2 41 9Z" fill="#79a97f" />
      <path d="M70 108q2-17-9-25m9 17q1-15 12-22" />
      <path d="M65 90Q50 94 46 75q17 1 19 15Z" fill="#90c88b" />
      <path d="M73 90q-1-19 19-22-2 18-19 22Z" fill="#54a277" />
      <path d="M161 109q-1-15 10-21m-9 14-9-14m35 25h15" opacity=".7" />
      <path d="M165 97q0-17 17-18-1 14-17 18Z" fill="#94c488" />
    </g>}
  </svg>
}

function DataPolicy() {
  return <section className="retire-policy panel">
    <div><Icon name="shield-check" /><div><h3>{uiText("保留内容")}</h3>
      <p>{uiText("业务代码、配置、容器、数据卷、备份和审计记录。归属不明的文件也会保留。")}</p></div></div>
    <div><Icon name="log-out" /><div><h3>{uiText("卸载与清理")}</h3>
      <p>{uiText("从目标节点卸载 Spearmint，清除本机面板账号、会话、节点密钥和缓存。")}</p></div></div>
    <div><Icon name="clock" /><div><h3>{uiText("60 秒撤销期")}</h3>
      <p>{uiText("多数投票节点验证通过后开始倒计时。期间任一集群管理员都可在此撤销计划。")}</p></div></div>
  </section>
}

function ScopeCards({ choice, select, inspect, pending, disabled }: {
  choice: string; select: (id: string) => void; inspect: (id: string) => void; pending?: string; disabled: boolean
}) {
  const { local, memberNodes, grove } = useConsole()
  const remote = memberNodes?.filter(n => !n.local && n.id !== local.data?.node_id)
  const selected = remote?.find(n => n.id === choice)
  const ready = !!local.data && !!memberNodes?.length && !disabled
  return <div className="retire-scope">
    <section className="retire-card panel">
      <header>
        <ToolArt />
        <h2>{uiText("退役单个节点")}</h2>
        <p>{uiText("仅此节点退出，其余成员继续运行。")}</p>
      </header>
      <div className="retire-choice">
        <label htmlFor="retire-member">{uiText("目标节点")}</label>
        <div className="retire-select">
          <Icon name={selected ? nodeIcon(selected) : 'server'} />
          <select id="retire-member" className="input" value={selected?.id ?? ''} disabled={!!pending || !remote?.length || !local.data}
            onChange={e => select(e.target.value)}>
            <option value="" hidden={!selected}>{!remote || !local.data ? uiText("正在读取最新状态…")
              : !remote.length ? uiText("没有其他可选节点")
              : selected ? uiText("清除选择") : uiText("选择要退役的节点")}</option>
            {remote?.map(n => <option key={n.id} value={n.id}>
              <Icon name={nodeIcon(n)} size={16} />
              <span className="retire-option-name">{n.name}</span><span className="retire-separator"> · </span>
              <span className="retire-option-id">{shortId(n.id)}</span>
            </option>)}
          </select>
        </div>
        <p><Icon name="info" size={15} />{uiText("如需退役本机，请从其他成员面板发起。")}</p>
        <button type="button" className="btn btn-primary" disabled={!ready || !selected}
          onClick={() => selected && inspect(selected.id)}>
          {pending && pending !== 'all' ? uiText("正在核对…") : uiText("检查退役条件")}<Icon name="arrow-right" size={15} />
        </button>
      </div>
    </section>
    <section className="retire-card retire-whole panel">
      <header>
        <ToolArt whole />
        <h2>{term('解散集群')}</h2>
        <p>{uiText("所有成员退出，包括当前面板。")}</p>
      </header>
      <div className="retire-choice">
        <strong>{uiText("目标集群")}</strong>
        <details>
          <summary><Icon name="network" /><strong>{grove.data?.realm?.name}</strong>
            <span>{uiText("全部 {0} 个节点", memberNodes?.length ?? '—')}</span><Icon name="chevron-down" size={16} />
          </summary>
          <ul>{memberNodes?.map(n => <li key={n.id}>
            <Icon name={nodeIcon(n)} size={16} /><span title={n.id}>{n.name}</span>
            {n.local && <Badge>{uiText("当前面板")}</Badge>}
            <small>{nodeConnectionLabel(n)}</small>
          </li>)}</ul>
        </details>
        <p><Icon name="alert-triangle" size={15} />{uiText("将卸载全组面板，互联集群不受影响。")}</p>
        <button type="button" className="btn btn-secondary" disabled={!ready} onClick={() => inspect('all')}>
          {pending === 'all' ? uiText("正在核对…") : uiText("检查整组影响")}<Icon name="arrow-right" size={15} />
        </button>
      </div>
    </section>
  </div>
}

function PlanReview({ plan, label, busy, invalid, send, edit }: {
  plan: Plan; label: (id: string) => string; busy: boolean; invalid: boolean
  send: (event?: FormEvent<HTMLFormElement>) => Promise<void>; edit: () => void
}) {
  const { local, session } = useConsole()
  const all = plan.target === 'all'
  const rows = [...plan.rows].sort((a, b) =>
    Number(!!b.blockers.length) - Number(!!a.blockers.length) || Number(b.selected) - Number(a.selected))
  const blocked = rows.filter(r => r.blockers.length).length
  return <section className="retire-review panel">
    <div className="retire-heading">
      <h2>{uiText("影响检查")}</h2>
      <button className="btn btn-secondary" type="button" disabled={busy} onClick={edit}>
        <Icon name="x" size={15} />{uiText("收起")}
      </button>
    </div>
    <div className={'retire-report' + (all ? ' retire-report-all' : '')}>
      <div className="retire-result" role="status">
        <strong>{all ? uiText("解散集群") + " · " + plan.name : uiText("退役单个节点") + " · " + label(plan.target)}</strong>
        <Badge tone={plan.passed ? 'green' : 'amber'}>{plan.passed ? uiText("检查通过") : uiText("{0} 台需处理", blocked)}</Badge>
      </div>
      <div className="retire-rows">
        {rows.map(row => <div key={row.node} className={row.blockers.length ? 'has-blocker' : ''}>
          <div className="retire-line">
            <Icon name={row.blockers.length ? 'alert-triangle' : 'check-circle'} size={16} />
            <strong title={row.node}>{label(row.node)}</strong>
            {row.voting && <Badge>{term('投票节点')}</Badge>}
            <span>{row.services === null ? uiText("未核实") : row.services + " " + uiText("项服务")}</span>
            <Badge tone={row.selected ? 'amber' : 'neutral'}>{row.selected ? term('退役') : uiText("保留")}</Badge>
          </div>
          {row.blockers.map(reason => <p key={reason}>{uiText(reason)}</p>)}
          {row.handoffs.map(item => <a className="text-link" key={item.id}
            href={withReturn(row.node === local.data?.node_id ? localServiceHref(item.id, 'access') : remoteServiceHref(row.node, item.id))}>
            {item.name}<Icon name="arrow-up-right" size={14} /></a>)}
        </div>)}
      </div>
    </div>
    {plan.passed ? <form autoComplete="off" onSubmit={e => void send(e)}>
      <h3><Icon name="lock" size={16} />{uiText("身份验证")}</h3>
      <div className="retire-fields">
        <label className="field-label">{uiText("输入集群全名「{0}」", plan.name)}
          <input className="input" name="confirmation" required maxLength={128} spellCheck={false} /></label>
        <label className="field-label">{uiText("账号 {0} 的密码", session.display_name || session.username)}
          <input className="input" name="password" type="password" required maxLength={256} autoComplete="current-password" /></label>
        <label className="field-label">{uiText("动态验证码")}
          <input className="input" name="code" autoComplete="one-time-code" inputMode="numeric" required maxLength={6} pattern="[0-9]{6}" /></label>
      </div>
      <div className="retire-actions">
        <strong><Icon name={all ? 'network' : 'server'} size={16} />
          {all ? uiText("全部 {0} 个节点", rows.length) : label(plan.target)} · {uiText("60 秒撤销期")}</strong>
        <button className="btn btn-danger" disabled={busy || invalid}>
          <Icon name="alert-triangle" size={16} />
          {busy ? uiText("正在核对…") : all ? uiText("开始解散集群倒计时") : uiText("开始退役节点倒计时")}
        </button>
      </div>
    </form> : <div className="retire-actions">
      <p>{uiText("请先处理清单中的问题，再重新检查。未向离线节点下发任务。")}</p>
      <button className="btn btn-primary" disabled={busy || invalid} onClick={() => void send()}>
        <Icon name="refresh" size={15} />{busy ? uiText("正在核对…") : uiText("重新检查")}
      </button>
    </div>}
  </section>
}

function Countdown({ job, label, busy, stale, cancel }: {
  job: Status; label: (id: string) => string; busy: boolean; stale: boolean; cancel: () => void
}) {
  const cooling = job.phase === 'cooling'
  const timed = cooling && !stale && job.remaining != null
  return <div className="retire-countdown panel">
    <div className="retire-clock" role="timer">
      <svg viewBox="0 0 120 120" aria-hidden="true">
        <circle cx="60" cy="60" r="54" />
        {timed && <circle cx="60" cy="60" r="54" pathLength="60" strokeDasharray={String(job.remaining) + ' 60'} />}
      </svg>
      {timed ? <><strong>{job.remaining}</strong>{uiText("秒")}</> : <Icon name="clock" size={38} />}
    </div>
    <h2>{job.target === 'all' ? uiText("整个 Grove 即将凋萎") : uiText("即将退役 ·") + " " + label(job.target || '')}</h2>
    {job.source && <p>{uiText("发起面板")} · {label(job.source)}</p>}
    {!stale && <p role="status">{cooling ? uiText("倒计时结束前可撤销，关闭页面不会停止计划。") : uiText("正在核对全部节点的最终回执")}</p>}
    {cooling && <button className="btn btn-primary" disabled={busy} onClick={cancel}>
      <Icon name="arrow-left" size={16} />{uiText("撤销计划")}</button>}
  </div>
}

const path = '/grove/retirement'

function GroveRetirement() {
  const { session, onUnauthorized, memberNodes, grove } = useConsole()
  const [choice, select] = useState('')
  const [plan, review] = useState<Plan>()
  const [pending, setPending] = useState<string>()
  const [error, warn] = useState('')
  const [accepted, update] = useState<{ data: Status; at: number }>()
  const poll = usePoll<Status>(path, onUnauthorized, 1000)
  const job = accepted && accepted.at >= (poll.requestedAt ?? 0) ? accepted.data : poll.data
  const active = job?.phase === 'cooling' || job?.phase === 'checking'
  const members = new Map(memberNodes?.map(n => [n.id, n.name]))
  const names = new Set<string>()
  const duplicates = new Set<string>()
  for (const name of members.values()) {
    if (names.has(name)) duplicates.add(name)
    names.add(name)
  }
  function label(id: string) {
    const name = members.get(id)
    return !name ? shortId(id) : duplicates.has(name) ? name + ' · ' + shortId(id) : name
  }
  const stale = !!plan && !currentRetirementMembers(plan, grove.data?.realm?.name, members)
  const busy = !!pending
  const unavailable = !!poll.error || !job
  const report = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (plan || error || active) report.current?.focus()
  }, [plan, error, active])
  useEffect(() => {
    if (active && plan) review(undefined)
  }, [active, plan])

  function reset() {
    review(undefined)
    warn('')
  }
  async function send(target: string, event?: FormEvent<HTMLFormElement>, cancel = false) {
    event?.preventDefault()
    if (busy || (!cancel && (active || unavailable))) return
    const form = event?.currentTarget
    if (form && (!plan?.passed || plan.target !== target || stale)) return
    const body = cancel ? { id: job?.id } : form ? {
      target, review: plan?.review, cleanup: 'uninstall-panel-v1', ...Object.fromEntries(new FormData(form))
    } : { target }
    form?.reset()
    if (!cancel && target === 'all') select('')
    setPending(target)
    warn('')
    if (!form) review(undefined)
    try {
      const options = { method: 'POST', body: JSON.stringify(body),
        headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token } }
      if (!form && !cancel) {
        const next = await api<Plan>(path + '/preview', options)
        if (matchesRetirementTarget(next, target)) review(next)
        else warn("清单已变化或有阻止项，请重新核对。")
      } else {
        const data = await api<Status>(path + (cancel ? '/cancel' : '/begin'), options)
        update({ data, at: performance.now() })
        review(undefined)
        select('')
      }
    } catch (e) {
      review(undefined)
      if (e instanceof ApiError && e.status === 401) onUnauthorized()
      warn(e instanceof ApiError ? e.message : "未收到面板回执，请先核对任务状态。")
    } finally { setPending(undefined) }
  }
  return <div className="retire">
    {poll.error && <Notice tone="amber">{poll.errorStatus === 410 ? uiText("本面板已退役。") : uiText("面板未响应，当前进度待核实。")}</Notice>}
    {!active && <>
      {!plan && !busy && job && outcome[job.phase] && <div role="status">
        <Notice tone={['done', 'cancelled'].includes(job.phase) ? 'green' : 'amber'}>
          {outcome[job.phase]} {job.missing?.map(label).join('、')}
        </Notice>
      </div>}
      <ScopeCards choice={choice} select={id => { reset(); select(id) }} inspect={id => void send(id)}
        pending={pending} disabled={busy || unavailable} />
    </>}
    <div className="retire-feedback" tabIndex={-1} ref={report}>
      {error && <div role="alert"><Notice tone="amber">{uiText(error)}</Notice></div>}
      {active ? <Countdown job={job} label={label} busy={busy} stale={!!poll.error} cancel={() => void send(job.target || '', undefined, true)} />
        : plan && (stale ? <Notice tone="amber">{uiText("清单已变化或有阻止项，请重新核对。")}</Notice>
          : <PlanReview plan={plan} label={label} busy={busy} invalid={unavailable}
              send={event => send(plan.target, event)} edit={reset} />)}
    </div>
    <DataPolicy />
  </div>
}

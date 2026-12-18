import { uiText } from './i18n'
import { useEffect, useRef, useState } from 'react'
import { api, usePoll } from './api'
import { useConsole } from './console-data'
import { nodeIcon } from './node-types'
import { Badge, Icon, Loading, Notice } from './ui'
import './grove-split.css'

type Member = { id: string; status: string; public: boolean; neighbors: number; can_vote: boolean | null }
type Side = { members: number; voters: string[]; votes: number; required: number; minimum: number
  isolated: string[]; critical: string[]; unready: string[]; issues: string[]; unavailable: string[]
  unknown: string[]; limited: boolean; disconnected: string[] }
export type Summary = { configuration: string; checked_at: number; roster: string[]; required: number; ready: number
  admins: number; current: boolean; pending: boolean; members: Member[]; min_voters: number; max_voters: number }
type LinkProblem = { node: string; source?: string; target?: string; reason: string }
export type Simulation = Summary & { moving: Side; remaining: Side; groups: string[]; issues: string[]; passed: boolean
  alternatives: string[]; review: string
  rehearsal?: { scheduled: number; unconfirmed: string[]; unsupported: string[]; more?: boolean; probing?: boolean; problems?: LinkProblem[] } }
export type Choice = { moving: string[]; selected?: string[] }
type RosterEditor = { voterDraft?: string[]; editVoters: (ids?: string[]) => void }
type Label = (id: string) => string
type Transition = { merge?: boolean; id?: string; phase: 'preparing' | 'committing' | 'done' | 'expired' | 'idle'; name?: string }
export const state: Record<string, string> = { get ready() { return uiText("已就绪") }, get upgrade() { return uiText("待升级核实") }, get mesh() { return uiText("检查 Mesh 配置") },
  get sync() { return uiText("等待目录同步") }, get pending() { return uiText("变更确认中") }, get offline() { return uiText("未连接") }, get unknown() { return uiText("未收到回执") }, get departed() { return uiText("已离开") } }
const blockers: Record<string, string> = { get current_quorum() { return uiText("当前 Grove 还无法确认多数票，请先恢复现有投票节点的连接。") },
  get no_admin() { return uiText("请先设置有效的 Grove 管理员。") }, get pending() { return uiText("请等待正在进行的名单或账号变更完成。") } }
const sides = ['remaining', 'moving'] as const
const title = { get remaining() { return uiText("原 Grove") }, get moving() { return uiText("新 Grove") } }
const toggle = (ids: string[], id: string) => ids.includes(id) ? ids.filter(n => n !== id) : [...ids, id]
const voters = (plan: Simulation) => [...plan.remaining.voters, ...plan.moving.voters]
function countVoters(ids: string[], choice: Choice, key: typeof sides[number]) {
  return ids.filter(id => choice.moving.includes(id) === (key === 'moving')).length
}

function Allocation({ members, label, moving, change }: {
  members: Member[]; label: Label; moving: string[]; change: (moving: string[]) => void
}) {
  const { listedNodes } = useConsole()
  const nodes = new Map(listedNodes.map(n => [n.id, n]))
  const [query, search] = useState('')
  const [checked, select] = useState<string[]>([])
  const [drag, setDrag] = useState<string[]>([])
  const source = drag[0] && moving.includes(drag[0]) ? 'moving' : 'remaining'
  const move = (ids: string[], toNew: boolean) => {
    const next = members.filter(n => ids.includes(n.id) ? toNew : moving.includes(n.id))
    change(next.map(n => n.id))
    select([]); setDrag([]); search('')
  }
  return <>
    <div className="split-tools">
      <div><h2>{uiText("选择要分出去的节点")}</h2><p>{uiText("点击箭头或拖动节点，也可以勾选后批量移动。")}</p></div>
      <label className="search-box"><Icon name="search" size={15} />
        <input type="search" aria-label={uiText("搜索节点")} placeholder={uiText("搜索节点")} value={query}
          onChange={e => { search(e.target.value); select([]) }} /></label>
    </div>
    <div className="split-columns">
      {sides.map(key => {
        const right = key === 'moving'
        const group = members.filter(n => moving.includes(n.id) === right)
        const visible = group.filter(n => (label(n.id)+' '+n.id).toLowerCase().includes(query.trim().toLowerCase()))
          .sort((a,b) => label(a.id).localeCompare(label(b.id), 'zh-CN'))
        const picked = visible.filter(n => checked.includes(n.id)).map(n => n.id)
        const action = right ? uiText("移回原 Grove") : uiText("移入新 Grove")
        const target = drag.length > 0 && source !== key
        return <section key={key} className={'split-list '+key+(target ? ' drop' : '')} aria-label={title[key]}
          onDragOver={e => { if (target) e.preventDefault() }}
          onDrop={e => { e.preventDefault(); if (target) move(drag, right) }}>
          <header><Icon name={right ? 'sprout' : 'leaf'} size={17} /><strong>{title[key]}</strong>
            <span>{group.length} {uiText("台")}</span>
            {visible.length > 0 && <div>
              {!!picked.length && <button className="text-link" onClick={() => move(picked, !right)}>
                {right ? uiText("移回") : uiText("移入")} {picked.length} {uiText("台")} <Icon name={right ? 'arrow-left' : 'arrow-right'} size={14} /></button>}
              <button className="text-link" onClick={() => select(picked.length === visible.length ? [] : visible.map(n => n.id))}>
                {picked.length === visible.length ? uiText("取消全选") : query ? uiText("全选结果") : uiText("全选")}</button></div>}
          </header>
          <div className="split-items">
            {visible.map(n => <div key={n.id} className={'split-row'+(picked.includes(n.id) ? ' picked' : '')}
              draggable onDragStart={e => {
                e.dataTransfer.effectAllowed = 'move'
                e.dataTransfer.setData('text/plain', label(n.id))
                setDrag(picked.includes(n.id) ? picked : [n.id])
              }} onDragEnd={() => setDrag([])}>
              <label><input type="checkbox" aria-label={uiText("选择") + " "+label(n.id)} checked={picked.includes(n.id)}
                onChange={() => select(toggle(picked, n.id))} />
                <Icon name={nodeIcon(nodes.get(n.id) || {})} size={17} /><strong>{label(n.id)}</strong>
                {nodes.get(n.id)?.local && <small>{uiText("本机")}</small>}</label>
              {n.status !== 'ready' && <Badge tone="amber">{state[n.status] || uiText("待核实")}</Badge>}
              <button className="icon-button" aria-label={label(n.id)+' '+action} title={action} onClick={() => move([n.id], !right)}>
                <Icon name={right ? 'arrow-left' : 'arrow-right'} size={16} /></button>
            </div>)}
            {!visible.length && <div className="split-empty"><Icon name={query ? 'search' : right ? 'sprout' : 'leaf'} size={30} />
              <strong>{query ? uiText("没有匹配的节点") : right ? uiText("把节点移到这里") : uiText("原 Grove 至少保留一台节点")}</strong>
              {!query && right && <small>{uiText("系统会自动为两边安排投票节点")}</small>}</div>}
          </div>
        </section>
      })}
    </div>
  </>
}

const linkReasons: Record<string, string> = {
  get tls_timeout() { return uiText("TLS 握手超时") }, get timeout() { return uiText("连接超时") }, get refused() { return uiText("连接被拒绝") },
  get capacity() { return uiText("连接名额暂满") }, get failed() { return uiText("直连未成功") },
}

function linkProblem(problem: LinkProblem, label: Label) {
  if (!problem.source || !problem.target) return label(problem.node)+" " + uiText("与组内其他节点之间没有可用的 Mesh 拨号地址。")
  return label(problem.source)+' → '+label(problem.target)+" " + uiText("· 最近一次直连 ·") + " "+(linkReasons[problem.reason] ?? uiText("未成功"))
}

function outcome(side: Side, label: Label) {
  const { issues, voters, critical, unready, disconnected } = side
  if (unready.length) return uiText("请先恢复连接或完成同步。")
  if (issues.includes('login')) return side.unknown.length
    ? uiText("请先在「平台维护」更新以下节点，再重新核对管理员登录能力。")
    : uiText("本组缺少能验证当前管理员登录的投票节点，请调整分组。")
  if (issues.includes('duplicate_origin')) return uiText("投票节点的面板地址重复，请选择不同地址的节点。")
  if (issues.includes('size')) return voters.length < side.minimum
    ? uiText("还需") + " "+(side.minimum-voters.length)+" " + uiText("台具有独立面板地址的投票节点。") : uiText("投票节点过多，请减少投票人数。")
  if (disconnected.length) return disconnected.map(label).join('、')+" " + uiText("尚未连通本组。分裂后不能再借另一组中转。")
  if (side.limited) return uiText("暂未找到合适的投票组合。可在高级设置中指定名单后重新验证。")
  if (issues.includes('quorum')) return uiText("分开后最多可联系") + " "+side.votes+" " + uiText("票，需要") + " "+side.required+" " + uiText("票。请加入能连接两端的节点。")
  if (issues.includes('isolated')) return side.isolated.map(label).join('、')+" " + uiText("无法联系组内多数投票节点。")
  if (voters.length < 3) return uiText("需要全部") + " "+voters.length+" " + uiText("台投票节点在线，任一离线都无法续期或变更成员。")
  if (critical.length) return critical.map(label).join('、')+" " + uiText("中任一台离线，组内就无法形成多数。")
  return uiText("任意一台节点离线后，仍能形成多数票。")
}

function Planning({ plan, choice, label, choose, disabled, voterDraft, editVoters }: RosterEditor & {
  plan: Simulation; choice: Choice; label: Label; choose: (c: Choice) => void; disabled: boolean
}) {
  const proposed = voterDraft ?? choice.selected ?? voters(plan)
  const checking = !plan.passed && plan.rehearsal?.more
  const probed = plan.rehearsal?.probing ?? !!plan.rehearsal?.scheduled
  const outdated = !plan.rehearsal && !plan.issues.length && sides.some(key => plan[key].disconnected.length)
    && sides.every(key => !plan[key].unready.length)
  const incomplete = outdated || checking || !!plan.rehearsal?.unsupported.length || !!plan.rehearsal?.unconfirmed.length
  return <>
    <div className="split-tools"><div><h2>{voterDraft ? uiText("上次核对结果") : plan.passed && !plan.remaining.unready.length
      ? uiText("两边都可以独立运行") : checking ? uiText("正在尝试其他组内路径") : uiText("分裂预检尚未通过")}</h2>
      {voterDraft ? <p>{uiText("正在编辑投票名单，已暂停路径核对。")}</p> :
        <p>{checking ? uiText("保留当前分组，稍后自动核对。") : probed ? uiText("已预演组内连接并复核双向心跳。") : uiText("只计算各自组内的连接。")}
          {choice.selected ? uiText("当前使用手动名单。") : uiText("已自动规划投票名单。")}</p>}</div></div>
    {outdated && <Notice tone="amber">{uiText("当前面板未执行组内连接预演。请更新发起面板后重新核对。")}</Notice>}
    {!plan.passed && !!plan.rehearsal?.unsupported.length && <Notice tone="amber">
      {plan.rehearsal.unsupported.map(label).join('、')} {uiText("暂不支持自动预演。请在「平台维护」更新后重新核对。")}
    </Notice>}
    {!plan.passed && !!plan.rehearsal?.unconfirmed.length && <Notice tone="amber">
      {plan.rehearsal.unconfirmed.map(label).join('、')} {uiText("未确认预演请求。")}{!voterDraft && uiText("稍后会自动重试。")}
    </Notice>}
    {plan.issues.filter(code => blockers[code]).map(code => <Notice key={code} tone="amber">{blockers[code]}</Notice>)}
    <div className="split-columns">{sides.map(key => {
      const side = plan[key]
      const blocked = !!(side.issues.length || side.unready.length)
      const fragile = !!side.critical.length
      const affected = side.unready.length ? side.unready : side.issues.includes('login') ? side.unknown : []
      const problems = plan.rehearsal?.problems?.filter(p => side.disconnected.includes(p.node) || side.isolated.includes(p.node))
      return <section className={'split-list split-result '+key} key={key}>
        <header><Icon name={key === 'moving' ? 'sprout' : 'leaf'} size={17} /><strong>{title[key]}</strong>
          <span>{side.members} {uiText("台")}</span><Badge tone={blocked ? 'red' : fragile ? 'amber' : 'green'}>
            {blocked ? checking && !voterDraft ? uiText("核对中") : uiText("未通过") : fragile ? uiText("存在单点风险") : uiText("可独立运行")}</Badge></header>
        <div className="split-diagnosis">
          <p className={blocked ? 'blocked' : fragile ? 'fragile' : ''}>
            <Icon name={blocked || fragile ? 'alert-triangle' : 'check-circle'} size={16} />{outcome(side, label)}</p>
          {problems?.map(problem => <p key={problem.node}>{linkProblem(problem, label)}</p>)}
          {affected.length > 0 && <p>{affected.map(id => label(id)+' · '+(side.unready.length
            ? state[plan.members.find(n => n.id === id)!.status] : uiText("待升级"))).join('、')}</p>}
          <strong>{blocked ? uiText("候选投票节点") : uiText("投票节点")} · {side.voters.length} {uiText("台")}</strong>
          {!!side.voters.length && <small>{uiText("至少需要")} {side.required} {uiText("票")}</small>}
          <div className="split-chips">{side.voters.map(id => <span key={id}>{label(id)}</span>)}</div>
        </div>
      </section>
    })}</div>
    {!incomplete && plan.alternatives.length > 0 && <div className="split-suggestions"><strong>{uiText("可选分组方案")}</strong>
      {plan.alternatives.map(id => <button key={id} className="btn btn-secondary btn-small" disabled={disabled || !!voterDraft}
        onClick={() => choose({ moving: toggle(choice.moving, id) })}>
        {uiText("将")}{label(id)}{choice.moving.includes(id) ? uiText("移回原 Grove") : uiText("移入新 Grove")}</button>)}</div>}
    {!!plan.groups.length && <p>{uiText("服务组「")}{plan.groups.join('」「')}{uiText("」会按节点归属拆分，服务留在原机器上。")}</p>}
    <details className="split-advanced"><summary><Icon name="sliders" size={15} />{uiText("高级设置 · 调整投票名单")}</summary>
      <div className="vote-intro">{uiText("每侧最多")} {plan.max_voters} {uiText("台。不能验证管理员登录的节点仍可作为普通成员和中继。")}
        <button className="text-link" disabled={disabled || !!voterDraft || !choice.selected}
          onClick={() => choose({ moving: choice.moving })}>{uiText("恢复自动规划")}</button></div>
      <div className="split-columns">{sides.map(key => {
        const count = countVoters(proposed, choice, key)
        return <section key={key}><strong>{title[key]} {uiText("· 已选")} {count} {uiText("台")}</strong>
        <span className="muted">{count ? " " + uiText("· 至少需要") + " "+(Math.floor(count/2)+1)+" " + uiText("票") : " " + uiText("· 至少选择 1 台")}</span>
        {plan.members.filter(n => choice.moving.includes(n.id) === (key === 'moving')).map(n =>
          <label key={n.id}><input type="checkbox" disabled={disabled || (!proposed.includes(n.id) && (!n.can_vote || n.status !== 'ready'))}
            checked={proposed.includes(n.id)} onChange={() => editVoters(toggle(proposed, n.id))} />
            {label(n.id)} {n.status !== 'ready' ? state[n.status] : n.can_vote === null ? uiText("待升级") : !n.can_vote ? uiText("仅普通成员") : ''}</label>)}
      </section>})}</div>
    </details>
  </>
}

export function SplitWizard({ members, label, choice, choose, plan, stale, busy, voterDraft, editVoters }: RosterEditor & {
  members: Member[]; label: Label; choice?: Choice; choose: (c?: Choice) => void; plan?: Simulation; stale: boolean; busy: boolean
}) {
  const { session, onUnauthorized, groveDetails } = useConsole()
  const { data: job, error } = usePoll<Transition>('/grove/split', onUnauthorized, 5000)
  const [draft, setDraft] = useState<string[]>([])
  const [review, setReview] = useState<string>()
  const [name, setName] = useState('')
  const [notice, setNotice] = useState('')
  const [submitting, submit] = useState(false)
  const [accepted, setAccepted] = useState('')
  const [proof, setProof] = useState('')
  const lastStep = useRef(1)
  const top = useRef<HTMLOListElement>(null)
  const step = !choice ? 1 : review ? 3 : 2
  const remaining = members.filter(n => !draft.includes(n.id))
  const waiting = job?.phase === 'preparing' || job?.phase === 'committing'
  const locked = submitting || waiting || !!accepted
  const disabled = stale || busy || locked
  const valid = !voterDraft && plan?.passed && !plan.remaining.unready.length
  const invalidSide = voterDraft && choice && plan && sides.find(key => {
    const count = countVoters(voterDraft, choice, key)
    return count < 1 || count > plan.max_voters
  })
  const mismatch = review && plan && (review !== plan.review || !valid)
  const target = name.trim()
  const sameName = target === groveDetails?.realm?.name
  const validAllocation = remaining.length > 0 && remaining.length < members.length &&
    remaining.length + draft.length === members.length

  useEffect(() => {
    if (lastStep.current !== step) {
      if (top.current && top.current.getBoundingClientRect().top < 70) top.current.scrollIntoView({ block: 'start' })
      lastStep.current = step
    }
  }, [step])
  useEffect(() => {
    if (mismatch && !locked && !stale) {
      setReview(undefined)
      setNotice(uiText("方案已变化，请重新核对两边的投票名单和风险。"))
    }
  }, [mismatch, stale, locked])
  function allocate(ids: string[]) {
    setDraft(ids); setNotice('')
  }
  function propose(next: Choice) {
    allocate(next.moving); choose(next)
  }
  const post = <T,>(path: string, values: object) => api<T>('/grove/split' + path, { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token }, body: JSON.stringify(values) })
  async function run(action: () => Promise<string>) {
    if (submitting) return
    submit(true); setNotice('')
    try { setNotice(await action()) }
    catch (e) { setNotice(e instanceof Error ? e.message : uiText("请重新核对进度。")) }
    finally { submit(false) }
  }
  function execute() {
    if (disabled || !valid || mismatch || !review || !choice || !plan || !target || sameName || !job || error) return
    void run(async () => {
      const receipt = await post<{waiting:string[]}>('', { moving: choice.moving, selected: voters(plan),
        compact: sides.some(key => plan[key].voters.length < 3), configuration: plan.configuration, review,
        name: target, confirm: true })
      setAccepted(receipt.waiting.length ? uiText("正在补发回执 ·") + " "+receipt.waiting.map(label).join('、') : uiText("全部节点已确认，切换后请重新登录。"))
      return ''
    })
  }
  return <div className="split-wizard">
    {notice && <Notice tone="amber">{notice}</Notice>}
    {waiting || accepted ? <Notice title={job?.merge ? uiText("正在合并集群") : uiText("正在拆分集群")}>{accepted || (job?.phase === 'preparing'
      ? uiText("正在逐台备份并预演…") : uiText("已确认切换至") + " "+job?.name+uiText("，完成后请重新登录。"))}</Notice> : <>
      <ol ref={top} className="split-progress" aria-label={uiText("分裂步骤")}>
        {[uiText("分配节点"),uiText("自动规划"),uiText("确认分裂")].map((text,i) => <li key={text} aria-current={step === i+1 ? 'step' : undefined}
          className={step > i+1 ? 'complete' : ''}><b>{step > i+1 ? <Icon name="check" size={14} /> : i+1}</b>{text}</li>)}
      </ol>
      <section className="panel split-panel" aria-busy={busy}>
        {step === 1 && <Allocation members={members} label={label} moving={draft} change={allocate} />}
        {step === 2 && choice && (plan ? <Planning label={label} plan={plan} choice={choice} choose={propose}
          voterDraft={voterDraft} editVoters={editVoters} disabled={disabled} /> :
          busy ? <Loading label={uiText("正在尝试组内直连并核对投票条件…")} /> : <p>{uiText("未取得方案，请重新核对。")}</p>)}
        {step === 3 && choice && plan && <div className="split-confirm">
          <label>{uiText("新 Grove 名称")}<input className="input" maxLength={40} autoFocus value={name} placeholder={uiText("输入名称")}
            disabled={locked} onChange={e => setName(e.target.value)} /></label>
          {sameName && <p role="alert">{uiText("请使用与原 Grove 不同的名称。")}</p>}
          <div className="split-columns">{sides.map(key => {
            const side = plan[key]
            return <section className={'split-list '+key} key={key}>
              <header><Icon name={key === 'moving' ? 'sprout' : 'leaf'} size={17} />
                <strong>{key === 'moving' ? target || title[key] : groveDetails?.realm?.name || title[key]}</strong><span>{side.members} {uiText("台")}</span></header>
              <div className="split-diagnosis">
                <div className="split-chips">{(key === 'moving' ? choice.moving : remaining.map(n => n.id))
                  .map(id => <span key={id}>{label(id)}</span>)}</div>
                <p>{uiText("投票节点 ·")} {side.voters.map(label).join('、')}</p>
                {!!side.critical.length && <p className="fragile">{outcome(side,label)}</p>}
              </div>
            </section>
          })}</div>
          <ul>
            <li>{uiText("原集群保留账号 ·")} {groveDetails?.users?.filter(user => user.enabled).map(user => user.name).join('、') || session.username}</li>
            <li>{uiText("新 Grove 只保留管理员")} <strong>{session.display_name || session.username}</strong>{uiText("，其他用户需要重新邀请。")}</li>
            <li>{uiText("服务留在当前机器。")}{plan.groups.length ? uiText("服务组「")+plan.groups.join('」「')+uiText("」将按节点归属拆分。") : ''}</li>
            <li>{uiText("双方使用独立的成员目录和证书。现有会话、旧邀请和恢复码将失效，切换后请重新登录并配置恢复码。")}</li>
          </ul>
          {error && <p role="alert">{uiText("暂时无法确认分裂任务状态，正在重试。")}</p>}
        </div>}
        {step === 2 && voterDraft && choice && plan ? <footer>
          <button className="btn btn-secondary" disabled={locked} onClick={() => editVoters(undefined)}>{uiText("取消调整")}</button>
          <span role="status">{invalidSide ? title[invalidSide]+" " + uiText("需选 1 至") + " "+plan.max_voters+" " + uiText("台投票节点")
            : uiText("路径核对已暂停，调整完成后请核对名单")}</span>
          <button className="btn btn-primary" disabled={disabled || !!invalidSide}
            onClick={() => propose({ ...choice, selected: voterDraft })}>{uiText("核对名单")}</button>
        </footer> : <footer>
          {step === 1 ? <button className="text-link" disabled={!draft.length} onClick={() => allocate([])}>{uiText("重置分配")}</button>
            : <button className="btn btn-secondary" disabled={locked} onClick={() => {
              setNotice(''); if (step === 3) setReview(undefined); else choose(undefined)
            }}><Icon name="arrow-left" size={14} />{step === 3 ? uiText("返回规划") : uiText("调整分组")}</button>}
          <span role="status">{step === 1 ? !remaining.length ? uiText("原 Grove 至少保留一台节点") :
            draft.length ? uiText("将分出") + " "+draft.length+" " + uiText("台节点") : uiText("请将节点移入新 Grove")
            : busy ? uiText("正在核对组内连接…") : step === 2 ? uiText("预演只临时建链，确认前不会分裂") : uiText("执行前将自动备份并预演")}</span>
          {step === 1 && <button className="btn btn-primary" disabled={!validAllocation || busy || locked}
            onClick={() => propose({ moving: draft })}>{uiText("自动规划")} <Icon name="arrow-right" size={15} /></button>}
          {step === 2 && <button className="btn btn-primary" disabled={disabled || !valid}
            onClick={() => { setNotice(''); setReview(plan?.review) }}>{uiText("下一步")} <Icon name="arrow-right" size={15} /></button>}
          {step === 3 && <button className="btn btn-primary"
            disabled={disabled || !target || sameName || !!mismatch || !valid || !job || !!error} onClick={execute}>
            {submitting ? uiText("正在核对全部节点…") : uiText("确认并分裂")}</button>}
        </footer>}
      </section>
    </>}
    {!job?.merge && job?.phase === 'done' && !accepted && <details><summary>{uiText("上次已切换至")} {job.name}</summary>
      <button className="text-link" disabled={submitting} onClick={() => void run(async () => {
        await navigator.clipboard.writeText((await post<{proof:string}>('/recovery', {})).proof)
        return uiText("已复制签名回执，仅可用于本次预演后失联的节点。")
      })}>{uiText("复制恢复回执")}</button></details>}
    {job?.phase === 'expired' && <details><summary>{uiText("预演已过期，未切换。若其他节点已完成，可补交同次回执。")}</summary>
      <input className="input" aria-label={uiText("恢复回执")} value={proof} onChange={e => setProof(e.target.value)} />
      <button className="text-link" disabled={submitting || !proof} onClick={() => void run(async () => {
        await post('/recovery', { proof: proof.trim() }); return uiText("已核实签名回执，等待本机切换。")
      })}>{uiText("恢复切换")}</button></details>}
  </div>
}

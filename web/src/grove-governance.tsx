import { useEffect, useRef, useState } from 'react'
import { api, ApiError, usePoll } from './api'
import { useConsole } from './console-data'
import { VoterDialog } from './grove-voters'
import { nodeIcon } from './node-types'
import { Badge, Icon, Loading, Modal, Notice, Panel, shortId } from './ui'
import './grove-governance.css'

type Member = { id: string; status: string; public: boolean; neighbors: number }
type Side = { members: number; voters: string[]; votes: number; required: number; ready: number;
  isolated: string[]; critical: string[]; unready: string[]; issues: string[] }
type Summary = { configuration: string; checked_at: number; roster: string[]; required: number; ready: number;
  admins: number; current: boolean; pending: boolean; members: Member[]; min_voters: number; max_voters: number }
type Simulation = Summary & { moving: Side; remaining: Side; groups: string[]; issues: string[]; passed: boolean }
type Choice = { moving: string[]; selected?: string[]; compact?: boolean }
const state: Record<string, string> = { ready: '已就绪', upgrade: '待升级核实', mesh: '检查 Mesh 配置',
  sync: '等待目录同步', pending: '变更确认中', offline: '未连接', unknown: '未收到回执', departed: '已离开' }
const blockers: Record<string, string> = { current_quorum: '当前 Grove 尚未核实多数票。', no_admin: '缺少有效管理员。',
  pending: '请等待进行中的名单或账号变更完成。', moving_unready: '移入新 Grove 的节点需要全部就绪。' }

function toggle(ids: string[], id: string) {
  return ids.includes(id) ? ids.filter(n => n !== id) : [...ids, id]
}

function SideCard({ title, side, label, min, max }: {
  title: string; side: Side; label: (node: string) => string; min: number; max: number
}) {
  const count = side.voters.length
  const messages: string[] = []
  if (count < min) messages.push(`还缺 ${min-count} 台投票节点`)
  if (count > max) messages.push(`超出投票上限 ${count-max} 台`)
  if (side.issues.includes('duplicate_origin')) messages.push('投票节点的面板地址重复')
  if (side.issues.includes('unready')) messages.push(`${count-side.ready} 台投票节点未就绪`)
  if (count >= min && side.issues.includes('quorum')) messages.push('内部路径无法组成多数')
  if (side.issues.includes('isolated')) messages.push(side.isolated.map(label).join('、') + ' 无法联系内部多数')
  if (side.critical.length) messages.push('单点依赖 · ' + side.critical.map(label).join('、'))
  return <section className="vote-side">
    <header><strong>{title}</strong><span>{side.members} 台成员</span>
      <Badge tone={side.issues.length || side.critical.length ? 'amber' : 'green'}>
        {side.issues.length ? '需调整' : side.critical.length ? '存在单点' : '可独立投票'}</Badge></header>
    <div className="vote-score"><b>{count}</b> 投票节点
      {count >= min && <><i /> 内部可达 <b>{side.votes}</b> 票 <span>需 {side.required} 票</span></>}</div>
    <p>{messages.join(' · ') || '按当前链路，任意一台节点离线后仍可形成多数。'}</p>
  </section>
}

type Transition = { id?: string; phase: 'preparing' | 'committing' | 'done' | 'expired' | 'idle'; name?: string; at?: number }

function SplitControls({ choice, simulation, proposed, disabled, label }: {
  choice: Choice; simulation: Simulation; proposed: string[]; disabled: boolean; label: (node: string) => string
}) {
  const { session, onUnauthorized } = useConsole()
  const { data } = usePoll<Transition>('/grove/split', onUnauthorized, 5000)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [notice, setNotice] = useState('')
  const [submitting, submit] = useState(false)
  const [proof, setProof] = useState('')
  const waiting = data?.phase === 'preparing' || data?.phase === 'committing'
  const post = <T,>(path: string, values: object) => api<T>('/grove/split' + path, { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token }, body: JSON.stringify(values) })
  async function run(action: () => Promise<string>) {
    submit(true); setNotice('')
    try { setNotice(await action()) }
    catch (error) { setNotice(error instanceof Error ? error.message : '请刷新页面核对进度。') }
    finally { submit(false); setOpen(false) }
  }
  const blocked = disabled || !simulation.passed || !!simulation.remaining.unready.length || submitting
  return <div className="split-controls">
    <div className="vote-intro"><span>{waiting ? data.phase === 'preparing' ? '正在逐台备份并预演…' :
      '已确认切换至 ' + data.name + '，完成后请重新登录。' :
      simulation.remaining.unready.length ? '执行前需要两侧全部节点在线并通过核对。' : '确认前只预检，不修改节点或服务。'}</span>
      <button className="btn btn-primary" disabled={blocked || waiting} onClick={() => setOpen(true)}>确认分裂方案</button></div>
    {notice && <Notice tone="amber">{notice}</Notice>}
    {data?.phase === 'done' && <details><summary>上次已切换至 {data.name}</summary>
      <button className="text-link" disabled={submitting} onClick={() => void run(async () => {
        await navigator.clipboard.writeText((await post<{proof:string}>('/recovery', {})).proof)
        return '已复制签名回执，仅可用于本次预演后失联的节点。'
      })}>复制恢复回执</button></details>}
    {data?.phase === 'expired' && <details><summary>预演已过期，未切换。若其他节点已完成，可补交同次回执。</summary>
      <input className="input" aria-label="恢复回执" value={proof} onChange={e => setProof(e.target.value)} />
      <button className="btn btn-secondary" disabled={!proof || submitting} onClick={() => void run(async () => {
        await post('/recovery', { proof: proof.trim() }); return '已核实签名回执，等待本机切换。'
      })}>恢复切换</button></details>}
    {open && <Modal title="确认分裂 Grove" onClose={() => { if (!submitting) setOpen(false) }}>
      <div className="stack">
        <label className="field-label">新 Grove 名称<input className="input" maxLength={40} value={name} onChange={e => setName(e.target.value)} /></label>
        <strong>移入新 Grove · {choice.moving.map(label).join('、')}</strong>
        <div>保留侧需要 {simulation.remaining.required} 票，新组需要 {simulation.moving.required} 票。新组仅保留当前管理员 {session.display_name || session.username}，其他用户需要重新邀请。</div>
        <Notice tone="amber">两边将使用独立的成员目录与 Mesh 证书。服务留在当前机器，跨组服务组按成员拆分。登录会话、旧邀请和恢复码将失效，请重新登录并配置恢复码。</Notice>
        <button className="btn btn-primary" disabled={blocked || !name.trim()} onClick={() => void run(async () => {
          const receipt = await post<{waiting: string[]}>('', { ...choice, selected: proposed, configuration: simulation.configuration, name: name.trim(), confirm: true })
          return receipt.waiting.length ? '正在补发回执 · ' + receipt.waiting.map(label).join('、') : '全部节点已确认，切换后请重新登录。'
        })}>{submitting ? '正在核对全部节点…' : '备份、核对并分裂'}</button>
      </div>
    </Modal>}
  </div>
}

export function Governance({ split }: { split: boolean }) {
  const { session, listedNodes, onUnauthorized } = useConsole()
  const [choice, choose] = useState<Choice>({ moving: [] })
  const [sample, setSample] = useState<{ data: Summary | Simulation; choice: Choice }>()
  const [refresh, retry] = useState(0)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  const [editing, edit] = useState<{ id: string; name: string; configuration: string }>()
  const [query, setQuery] = useState('')
  const data = sample?.data
  const simulation = data && 'moving' in data ? data : undefined
  const recalculating = sample?.choice !== choice
  const fragile = !!simulation && !!(simulation.remaining.critical.length || simulation.moving.critical.length)
  const proposed = choice.selected || (simulation && [...simulation.moving.voters, ...simulation.remaining.voters])
  const byId = new Map(listedNodes.map(n => [n.id, n]))
  const label = (id: string) => byId.get(id)?.name || shortId(id)
  const manual = useRef(false)
  useEffect(() => {
    const timer = setInterval(() => { if (!document.hidden) retry(n => n + 1) }, 30000)
    return () => clearInterval(timer)
  }, [])
  useEffect(() => {
    const controller = new AbortController()
    setBusy(true)
    const timer = setTimeout(async () => {
      const force = manual.current
      manual.current = false
      try {
        const result = await api<Summary | Simulation>('/grove/voters/preview', {
          method: 'POST', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(14000)]),
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
          body: JSON.stringify({ split, ...choice, refresh: force }),
        })
        if (controller.signal.aborted) return
        setSample({ data: result, choice }); setError('')
      } catch (failure) {
        if (controller.signal.aborted) return
        if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
        else setError(failure instanceof ApiError ? failure.message : '尚未完成核对，请稍后刷新。')
      } finally { if (!controller.signal.aborted) setBusy(false) }
    }, 160)
    return () => { clearTimeout(timer); controller.abort() }
  }, [choice, split, refresh, session.csrf_token, onUnauthorized])
  const roster = new Set(data?.roster)
  const rows = [...(data?.members || [])]
  if (data) for (const id of roster) if (!rows.some(n => id === n.id))
    rows.push({ id, status: 'departed', public: false, neighbors: 0 })
  const shown = rows.filter(n => (label(n.id) + ' ' + n.id).toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a, b) => Number(roster.has(b.id)) - Number(roster.has(a.id)) || label(a.id).localeCompare(label(b.id), 'zh-CN'))
  const missing = rows.filter(n => n.status === 'upgrade').length
  const refreshNow = () => { manual.current = true; retry(n => n + 1) }
  return <div className="vote-page">
    <header className="vote-title"><div><a className="back-link" href="#/nodes"><Icon name="arrow-left" size={15} />返回节点</a>
      <h1 id="page-title" tabIndex={-1}>投票与分裂预检</h1></div>
      <div className="vote-actions">{data && <small>{new Date(data.checked_at*1000).toLocaleTimeString()} 核对</small>}
        <button className="btn btn-secondary btn-small" onClick={refreshNow} disabled={busy}>
          <Icon name="refresh" size={14} />{busy ? '核对中' : '重新核对'}</button></div>
    </header>
    <nav className="vote-switch" aria-label="投票管理">
      <a href="#/governance" aria-current={!split ? 'page' : undefined}>当前投票名单</a>
      <a href="#/governance/split" aria-current={split ? 'page' : undefined}>分裂预检</a>
    </nav>
    {error && <Notice tone="amber">{error} {data && '当前保留上次结果。'}</Notice>}
    {!data && busy && <Loading label="正在核对各成员的投票状态…" />}
    {data && <>
      {!split ? <div className="vote-current">
        <div><small>当前投票节点</small><strong>{roster.size} 台</strong></div>
        <div><small>已核实就绪</small><strong>{data.ready} 台</strong></div>
        <div><small>多数门槛</small><strong>{data.required} 票</strong></div>
        <div><small>有效管理员</small><strong>{data.admins} 人</strong></div>
        <Badge tone={data.current && data.ready >= data.required && !data.pending && !error ? 'green' : 'amber'}>
          {error ? '待复核' : data.pending ? '名单调整中' : !data.current ? '目录同步中' : data.ready >= data.required ? '多数已就绪' : '多数待核实'}</Badge>
      </div> : <>
        <div className="vote-intro"><div>选择分到新 Grove 的节点。两边各需 {data.min_voters} 至 {data.max_voters} 台投票节点，按内部路径分别计算。</div>
          <button className="text-link" onClick={() => choose({ moving: [] })}>重置选择</button></div>
        <label><input type="checkbox" checked={!!choice.compact}
          onChange={e => choose({ ...choice, compact: e.target.checked })} /> 允许小规模 Grove（1 或 2 台投票节点）</label>
        {choice.compact && <p className="vote-warning">单节点需要 1 票，双节点需要 2 票。任一投票节点离线，所在一侧就无法续期或更改成员。</p>}
        {simulation && <div className="vote-sides" aria-busy={recalculating || !!error}>
          <SideCard title="原 Grove" side={simulation.remaining} label={label} min={data.min_voters} max={data.max_voters} />
          <SideCard title="新 Grove" side={simulation.moving} label={label} min={data.min_voters} max={data.max_voters} />
        </div>}
        <div className="vote-result" role="status">
          {error ? '上次预检已过期，请重新核对。' : recalculating || !simulation ? '正在重新计算两侧路径与多数票…'
            : !choice.moving.length ? '在下表勾选要分出的节点，投票名单会随选择自动推荐。' : <>
          <Badge tone={simulation.passed && !fragile ? 'green' : 'amber'}>
            {simulation.passed ? fragile ? '可形成多数，存在单点依赖' : '投票条件满足' : '尚未满足投票条件'}</Badge>
          {simulation.issues.map(reason => blockers[reason]).join(' ')}
          {simulation.remaining.unready.length > 0 && <span>原 Grove 待核实 · {simulation.remaining.unready.map(label).join('、')}</span>}
          {simulation.groups.length > 0 && <span>将跨越两侧的服务组 · {simulation.groups.join('、')}</span>}
          </>}
        </div>
      </>}
      {missing > 0 && <p className="vote-warning">{missing} 台成员需要升级后才能核实。它们仍保留原有投票资格。</p>}
      <Panel className="vote-members" title={split ? '分配节点' : 'Grove 成员'} action={<div className="vote-actions">
        {split && <button className="text-link" disabled={!choice.selected} onClick={() => choose({ ...choice, selected: undefined })}>恢复推荐名单</button>}
        <input type="search" className="input" aria-label="搜索成员" placeholder="搜索节点" value={query} onChange={e => setQuery(e.target.value)} />
      </div>}>
        <div className="vote-scroll"><table className="data-table"><thead><tr><th>节点</th><th>核对结果</th>
          {split ? <><th>分到新组</th><th>参与投票</th></> : <><th>双向直连</th><th>投票资格</th></>}</tr></thead>
          <tbody>{shown.map(n => {
            const voter = roster.has(n.id), moving = choice.moving.includes(n.id)
            return <tr key={n.id} className={moving ? 'vote-moving' : ''}>
              <td><span className="vote-name"><Icon name={nodeIcon(byId.get(n.id) || {})} size={16} />
                <strong>{label(n.id)}</strong>{byId.get(n.id)?.local && <small>本机</small>}
                {voter && <Badge tone="green">现任投票</Badge>}</span></td>
              <td><Badge tone={n.status === 'ready' ? 'green' : n.status === 'offline' ? 'neutral' : 'amber'}>{state[n.status] || '待核实'}</Badge></td>
              {split ? <>
                <td><input type="checkbox" aria-label={label(n.id)+' 分到新 Grove'} checked={moving} disabled={n.status === 'departed'}
                  onChange={() => choose({ ...choice, moving: toggle(choice.moving, n.id) })} /></td>
                <td><input type="checkbox" aria-label={label(n.id)+' 参与投票'} checked={!!proposed?.includes(n.id)}
                  disabled={!proposed || (!choice.selected && recalculating) || n.status === 'departed'}
                  onChange={() => choose({ ...choice, selected: toggle(proposed || [], n.id) })} /></td>
              </> : <><td>{n.status === 'ready' ? n.neighbors : '—'}</td>
                <td><button className="btn btn-secondary btn-small" disabled={!!error || !data.current || busy}
                  onClick={() => edit({ id: n.id, name: label(n.id), configuration: data.configuration })}>{voter ? '调整资格' : '设为投票节点'}</button></td></>}
            </tr>
          })}</tbody>
        </table></div>
        {!shown.length && <p className="muted">没有匹配的节点。</p>}
        <p className="vote-caption">{split ? '推荐优先保留就绪的现任投票节点，再参考公网端点与内部直连数补足。预检不会移动成员、复制账号或调整服务。'
          : '投票节点决定账号变更和新成员入网。建议选择长期在线的设备，调整资格不会移除节点。'}</p>
      </Panel>
    </>}
    {split && simulation && proposed && <SplitControls choice={choice} simulation={simulation} proposed={proposed}
      disabled={busy || recalculating || !!error} label={label} />}
    {editing && <VoterDialog node={editing} configuration={editing.configuration} close={() => { edit(undefined); refreshNow() }} />}
  </div>
}

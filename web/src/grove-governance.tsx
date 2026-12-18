import { uiText } from './i18n'
import { useEffect, useEffectEvent, useRef, useState } from 'react'
import { api, ApiError } from './api'
import { useConsole } from './console-data'
import { VoterDialog } from './grove-voters'
import { nodeIcon } from './node-types'
import { Badge, Icon, Loading, Notice, Panel, shortId } from './ui'
import { SplitWizard, type Choice, type Summary, type Simulation, state } from './grove-split'
import { MergePage } from './grove-merge'
import './grove-governance.css'

export function Governance({ split, merge = false }: { split: boolean; merge?: boolean }) {
  const { session, listedNodes, onUnauthorized } = useConsole()
  const [applied, setApplied] = useState<Choice>()
  const [voterDraft, setVoterDraft] = useState<string[]>()
  const choice = split ? applied : undefined
  function choose(next?: Choice) {
    setVoterDraft(undefined)
    setApplied(next)
  }
  const [sample, setSample] = useState<{ data: Summary | Simulation; choice?: Choice }>()
  const [refresh, retry] = useState(0)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(true)
  const [editing, edit] = useState<{ id: string; name: string; configuration: string }>()
  const [query, setQuery] = useState('')
  const data = sample?.data
  const simulation = data && 'moving' in data ? data : undefined
  const recalculating = sample?.choice !== choice
  const byId = new Map(listedNodes.map(n => [n.id, n]))
  const label = (id: string) => byId.get(id)?.name || shortId(id)
  const manual = useRef(false)
  const editingRoster = useEffectEvent(() => split && voterDraft !== undefined)
  useEffect(() => { if (!split) choose(undefined) }, [split])
  useEffect(() => {
    if (merge) return
    const controller = new AbortController()
    let poll: ReturnType<typeof setTimeout> | undefined
    function refreshVisible() {
      if (document.hidden || editingRoster()) poll = setTimeout(refreshVisible, 30000)
      else retry(n => n + 1)
    }
    if (editingRoster()) {
      poll = setTimeout(refreshVisible, 30000)
      return () => clearTimeout(poll)
    }
    setBusy(true)
    const timer = setTimeout(async () => {
      let nextCheck = 30000
      const force = manual.current
      manual.current = false
      try {
        const result = await api<Summary | Simulation>('/grove/voters/preview', {
          method: 'POST', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(choice ? 35000 : 14000)]),
          headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': session.csrf_token },
          body: JSON.stringify({ split: !!choice, ...choice, compact: !!choice, refresh: force || !!choice }),
        })
        if (controller.signal.aborted) return
        if ('rehearsal' in result && result.rehearsal?.more) nextCheck = 2500
        setSample({ data: result, choice }); setError('')
      } catch (failure) {
        if (controller.signal.aborted) return
        if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
        else setError(failure instanceof ApiError ? failure.message : uiText("尚未完成核对，请稍后刷新。"))
      } finally {
        if (!controller.signal.aborted) {
          setBusy(false)
          poll = setTimeout(refreshVisible, nextCheck)
        }
      }
    }, 160)
    return () => { clearTimeout(timer); clearTimeout(poll); controller.abort() }
  }, [choice, split, merge, refresh, session.csrf_token, onUnauthorized])
  const roster = new Set(data?.roster)
  const rows = [...(data?.members || [])]
  if (data) for (const id of roster) if (!rows.some(n => id === n.id))
    rows.push({ id, status: 'departed', public: false, neighbors: 0, can_vote: false })
  const shown = rows.filter(n => (label(n.id) + ' ' + n.id).toLowerCase().includes(query.trim().toLowerCase()))
    .sort((a, b) => Number(roster.has(b.id)) - Number(roster.has(a.id)) || label(a.id).localeCompare(label(b.id), 'zh-CN'))
  const missing = rows.filter(n => n.status === 'upgrade').length
  const refreshNow = () => { manual.current = true; retry(n => n + 1) }
  return <div className="vote-page">
    <header className="vote-title"><div><a className="back-link" href="#/nodes"><Icon name="arrow-left" size={15} />{uiText("返回节点")}</a>
      <h1 id="page-title" tabIndex={-1}>{merge ? uiText("合并集群") : uiText("投票与集群拆分")}</h1></div>
      {!merge && <div className="vote-actions">{data && <small>{new Date(data.checked_at*1000).toLocaleTimeString()} {uiText("核对")}</small>}
        <button className="btn btn-secondary btn-small" onClick={refreshNow} disabled={busy || !!voterDraft}>
          <Icon name="refresh" size={14} />{busy ? uiText("核对中") : uiText("重新核对")}</button></div>}
    </header>
    <nav className="vote-switch" aria-label={uiText("投票管理")}>
      <a href="#/governance" aria-current={!split && !merge ? 'page' : undefined}>{uiText("当前投票名单")}</a>
      <a href="#/governance/split" aria-current={split ? 'page' : undefined}>{uiText("拆分集群")}</a>
      <a href="#/governance/merge" aria-current={merge ? 'page' : undefined}>{uiText("合并集群")}</a>
    </nav>
    {merge && <MergePage />}
    {!merge && error && <Notice tone="amber">{error} {data && uiText("当前保留上次结果。")}</Notice>}
    {!merge && !data && busy && <Loading label={uiText("正在核对各成员的投票状态…")} />}
    {!merge && data && <>
      {split ? <SplitWizard members={data.members} label={label} choice={choice} choose={choose}
        voterDraft={voterDraft} editVoters={setVoterDraft} plan={simulation} stale={recalculating || !!error} busy={busy} /> : <>
      <div className="vote-current">
        <div><small>{uiText("当前投票节点")}</small><strong>{roster.size} {uiText("台")}</strong></div>
        <div><small>{uiText("已核实就绪")}</small><strong>{data.ready} {uiText("台")}</strong></div>
        <div><small>{uiText("多数门槛")}</small><strong>{data.required} {uiText("票")}</strong></div>
        <div><small>{uiText("有效管理员")}</small><strong>{data.admins} {uiText("人")}</strong></div>
        <Badge tone={data.current && data.ready >= data.required && !data.pending && !error ? 'green' : 'amber'}>
          {error ? uiText("待复核") : data.pending ? uiText("名单调整中") : !data.current ? uiText("目录同步中") : data.ready >= data.required ? uiText("多数已就绪") : uiText("多数待核实")}</Badge>
      </div>
      {missing > 0 && <p className="vote-warning">{missing} {uiText("台成员需要升级后才能核实。它们仍保留原有投票资格。")}</p>}
      <Panel className="vote-members" title={uiText("Grove 成员")} action={<div className="vote-actions">
        <input type="search" className="input" aria-label={uiText("搜索成员")} placeholder={uiText("搜索节点")} value={query} onChange={e => setQuery(e.target.value)} />
      </div>}>
        <div className="vote-scroll"><table className="data-table"><thead><tr><th>{uiText("节点")}</th><th>{uiText("核对结果")}</th>
          <th>{uiText("双向直连")}</th><th>{uiText("投票资格")}</th></tr></thead>
          <tbody>{shown.map(n => {
            const voter = roster.has(n.id)
            return <tr key={n.id}>
              <td><span className="vote-name"><Icon name={nodeIcon(byId.get(n.id) || {})} size={16} />
                <strong>{label(n.id)}</strong>{byId.get(n.id)?.local && <small>{uiText("本机")}</small>}
                {voter && <Badge tone="green">{uiText("现任投票")}</Badge>}</span></td>
              <td><Badge tone={n.status === 'ready' ? 'green' : n.status === 'offline' ? 'neutral' : 'amber'}>{state[n.status] || uiText("待核实")}</Badge></td>
              <td>{n.status === 'ready' ? n.neighbors : '—'}</td>
              <td><button className="btn btn-secondary btn-small" disabled={!!error || !data.current || busy}
                  onClick={() => edit({ id: n.id, name: label(n.id), configuration: data.configuration })}>{voter ? uiText("调整资格") : uiText("设为投票节点")}</button></td>
            </tr>
          })}</tbody>
        </table></div>
        {!shown.length && <p className="muted">{uiText("没有匹配的节点。")}</p>}
        <p className="vote-caption">{uiText("投票节点决定账号变更和新成员入网。建议选择长期在线的设备，调整资格不会移除节点。")}</p>
      </Panel>
      </>}
    </>}
    {editing && <VoterDialog node={editing} configuration={editing.configuration} close={() => { edit(undefined); refreshNow() }} />}
  </div>
}

import { currentLocale, uiText } from './i18n'
import { useEffect, useRef, useState } from 'react'
import { useConsole } from './console-data'
import { errorText, Graft, post, type Endpoint } from './graft'
import { Badge, Notice, Panel, shortId } from './ui'
import { usePoll } from './api'
import { GraftPairing, type Connection } from './graft-pairing'

type Side = { id: string; name: string; nodes: { id: string; voter: boolean; was_voter: boolean; name?: string; origin: string }[] }
type Job = { phase: 'idle' | 'preparing' | 'committing' | 'done' | 'expired'; name?: string; merge?: boolean }

type Summary = { sides: Side[]; name: string; from: string; members: number; voters: number; expires: number; accounts: {name: string; admin: boolean}[] }
type Result = { summary: Summary; plan: string }
type Incoming = { type: 'invite' | 'review' | 'ready' | 'decision'; value: string }
type Step = 'start' | 'invited' | 'received' | 'proposed' | 'reviewed' | 'prepared' | 'ready' | 'committed' | 'done'

function mergeError(error: unknown) {
  // Only match known, complete messages from the merge protocol.
  return uiText(typeof error === 'string' ? error : errorText(error))
}

function Merge({ link, other, initiator }: { link: Graft; other: Endpoint; initiator: boolean }) {
  const { session } = useConsole()
  const [step, setStep] = useState<Step>('start')
  const [proposal, setProposal] = useState<Result>()
  const [busy, setBusy] = useState(false)
  const [status, tell] = useState('')
  const [value, remember] = useState('')
  const [confirm, checked] = useState(false)
  const summary = proposal?.summary
  function send<T>(action: string, args: object) {
    return post<T>(session, '/grove/merge/' + action, { peer: other.node, ...args }, link.signal).then(result => {
      if ((action === 'plan' || action === 'review') && !Array.isArray((result as Result).summary?.sides))
        throw Error(uiText("请先更新两侧面板，以便核对完整的合并名单。"))
      return result
    })
  }
  function relay(type: Incoming['type'], value: string) {
    link.port.postMessage({ merge: { type, value } })
  }
  useEffect(() => {
    function message(event: MessageEvent) {
      const data: Incoming = event.data?.merge
      if (!data || typeof data.value !== 'string' || data.value.length > 262144) return
      let next: Step
      if (!initiator && data.type === 'invite' && step === 'start') next = 'received'
      else if (data.type === 'review' && step === 'invited') next = 'reviewed'
      else if (data.type === 'ready' && step === 'proposed') next = 'ready'
      else if (data.type === 'decision' && step === 'prepared') {
        setBusy(true)
        // Only deliver the signed decision for the plan this panel already staged.
        send('finish', { proof: data.value }).then(() => setStep('done')).catch(err =>
          tell(mergeError(err) + " " + uiText("请从另一侧已切换节点复制恢复回执。"))).finally(() => setBusy(false))
        return
      } else return
      remember(data.value); setStep(next); checked(false); tell('')
    }
    link.port.addEventListener('message', message)
    return () => link.port.removeEventListener('message', message)
  }, [link, step, other.node, session, initiator])
  async function advance() {
    setBusy(true); tell('')
    try {
      if (step === 'start') {
        const { offer } = await send<{offer:string}>('offer', {})
        setStep('invited'); relay('invite', offer)
      } else if (step === 'received') {
        const result = await send<Result>('plan', { offer: value })
        setProposal(result); setStep('proposed'); relay('review', result.plan)
      } else if (step === 'reviewed' && !proposal) {
        setProposal(await send<Result>('review', { plan: value }))
      } else if (step === 'reviewed' && proposal && confirm) {
        const result = await send<{ ballots: string }>('prepare', { plan: proposal.plan, confirmed: true })
        setStep('prepared'); relay('ready', result.ballots)
      } else if (step === 'ready' && proposal && confirm) {
        const result = await send<{ proof: string }>('accept', { plan: proposal.plan, ballots: value, confirmed: true })
        setStep('committed'); relay('decision', result.proof)
      }
    } catch (err) { tell(mergeError(err)) }
    finally { setBusy(false) }
  }
  const approval = (step === 'reviewed' && proposal) || step === 'ready'
  const action = step === 'start' && initiator ? uiText("邀请对方并入") : step === 'received' ? uiText("接受并入") :
    step === 'reviewed' && !proposal ? uiText("核对合并方案") : step === 'reviewed' ? uiText("确认方案并预演") : step === 'ready' ? uiText("确认合并并切换") : ''
  return <Panel title={uiText("合并方案")}>
    <div className="stack">
      <p>{initiator ? uiText("对方并入当前集群") : uiText("当前集群并入对方")} · {other.name} · {other.node.slice(-8)}</p>
      {step === 'received' && <Notice tone="amber">{other.name} {uiText("邀请将当前 Grove 并入对方。")}</Notice>}
      {summary && <><strong>{summary.from} → {summary.name} · {uiText("{0} 台成员 · {1} 台投票节点 · 至少需要 {2} 票", summary.members, summary.voters, Math.floor(summary.voters / 2) + 1)}</strong>
        <div className="columns-2">{summary.sides.map(side => <section key={side.id}>
          <strong>{side.name} · {side.nodes.length} {uiText("台")}</strong>
          {side.nodes.map(node => <div className="vote-intro" key={node.id}>
            <span title={node.origin}>{node.name || node.origin} · {shortId(node.id)}</span>
            <Badge tone={node.voter ? 'green' : node.was_voter ? 'amber' : 'neutral'}>
              {node.voter ? uiText("投票节点") : node.was_voter ? uiText("改为普通节点") : uiText("普通节点")}</Badge>
          </div>)}
        </section>)}</div>
        <div className="vote-actions">{summary.accounts.map(u => <Badge key={u.name} tone={u.admin ? 'amber' : 'neutral'}>{u.name} · {u.admin ? uiText("管理员") : uiText("操作员")}</Badge>)}</div>
        <span>{uiText("方案有效至 {0}，过期后请重新连接。", new Date(summary.expires * 1000).toLocaleTimeString(currentLocale().language))}</span></>}
      {approval && <>
        <Notice tone="amber">{uiText("双方确认后将逐台备份并切换为一个集群，无法用互联开关撤销。两侧管理员都能管理所有节点。服务和数据保留在原机。旧会话、邀请和恢复码失效。请核实两侧投票节点的 Mesh 端口互通。")}</Notice>
        <label><input type="checkbox" checked={confirm} onChange={e => checked(e.target.checked)} /> {uiText("已核对两边的账号、投票节点与连通性")}</label>
      </>}
      {action ? <div><button className="btn btn-secondary" disabled={busy || (!!approval && !confirm)} onClick={advance}>
        {busy ? uiText("正在核对…") : action}</button></div> :
        <strong>{['done', 'committed'].includes(step) ? uiText("已提交，等待节点切换。请保持两侧页面打开，完成后重新登录。") : uiText("等待对方面板确认，请保持本页面打开。")}</strong>}
      {status && <Notice tone="amber">{status}</Notice>}
    </div>
  </Panel>
}

export function MergePage() {
  const { session, local, grove, onUnauthorized } = useConsole()
  const realm = grove.data?.realm
  const node = local.data?.node_id
  const [active, setActive] = useState<{ connection: Connection; link: Graft }>()
  const [notice, setNotice] = useState('')
  const [proof, setProof] = useState('')
  const [attempt, retry] = useState(0)
  const holder = useRef<Connection | undefined>(undefined)
  const { data: job, error } = usePoll<Job>('/grove/split', onUnauthorized, 4000)
  function close(message = '') {
    holder.current?.channel.close()
    holder.current = undefined
    setActive(undefined)
    setNotice(message)
    retry(n => n + 1)
  }
  useEffect(() => () => holder.current?.channel.close(), [])
  useEffect(() => {
    if (!active) return
    const { connection, link } = active
    const port = connection.port
    port.onmessage = event => {
      if (event.data?.close) close(uiText("对方已断开连接。"))
    }
    return () => { port.onmessage = null; link.close() }
  }, [active])
  function connected(connection: Connection) {
    holder.current = connection
    setNotice('')
    setActive({ connection, link: new Graft(connection.port, connection.remote.origin, session) })
  }
  async function recover(copy: boolean) {
    try {
      const result = await post<{proof: string}>(session, '/grove/split/recovery', copy ? {} : { proof: proof.trim() })
      if (copy) await navigator.clipboard.writeText(result.proof)
      setNotice(copy ? uiText("已复制本次切换的签名回执。") : uiText("已核实提交回执，等待本机切换。"))
    } catch (e) { setNotice(mergeError(e)) }
  }
  return <div className="stack">
    <Notice title={realm?.name}>{uiText("请在两侧以同一位个人管理员登录。所有节点须在线并完成同步。合并方案会交换成员地址、账号名、角色和公开身份。两边合计至少需要 3 台投票节点。超过 7 台时自动从两侧选出 7 台，其余保留普通成员身份。双方确认前不会切换。")}</Notice>
    {active ? <>
      <div className="vote-intro"><span>{active.connection.remote.origin}</span>
        <button className="text-link" onClick={() => close()}>{uiText("关闭连接")}</button></div>
      <Merge link={active.link} other={active.connection.remote} initiator={active.connection.initiator} />
    </> : error ? <Notice tone="amber">{mergeError(error)}</Notice> :
      !realm || !node || !job ? <Notice>{uiText("正在读取集群状态…")}</Notice> :
      job.phase === 'preparing' || job.phase === 'committing' ? <Notice>{uiText("已有切换计划，正在等待其他成员。")}</Notice> :
      <GraftPairing key={realm.id + node + attempt} merging me={{ realm: realm.id, node, session, merging: true }} connected={connected} ended={close} />}
    {job?.merge && job.phase === 'done' && <details><summary>{uiText("上次已切换至")} {job.name}</summary>
      <button className="text-link" onClick={() => void recover(true)}>{uiText("复制恢复回执")}</button></details>}
    {job?.merge && job.phase === 'expired' && <Panel title={uiText("预演已过期")}>
      <p>{uiText("本机尚未切换。如果对方已提交，请从完成切换的节点复制本次恢复回执。")}</p>
      <textarea className="input" aria-label={uiText("恢复回执")} value={proof} onChange={e => setProof(e.target.value)} />
      <button className="btn btn-secondary" disabled={!proof.trim()} onClick={() => void recover(false)}>{uiText("恢复切换")}</button>
    </Panel>}
    {notice && <Notice>{notice}</Notice>}
  </div>
}

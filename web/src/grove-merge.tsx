import { useEffect, useState } from 'react'
import { useConsole } from './console-data'
import { errorText, Graft, post, type Endpoint } from './graft'
import { Badge, Notice, Panel } from './ui'

type Summary = { name: string; from: string; members: number; voters: number; expires: number; accounts: {name: string; admin: boolean}[] }
type Result = { summary: Summary; plan: string }
type Incoming = { type: 'invite' | 'review' | 'ready' | 'decision'; value: string }
type Step = 'start' | 'invited' | 'received' | 'proposed' | 'reviewed' | 'prepared' | 'ready' | 'committed' | 'done'

export function Merge({ link, other }: { link: Graft; other: Endpoint }) {
  const { session } = useConsole()
  const [step, setStep] = useState<Step>('start')
  const [proposal, setProposal] = useState<Result>()
  const [busy, setBusy] = useState(false)
  const [status, tell] = useState('')
  const [value, remember] = useState('')
  const [opened, expand] = useState(false)
  const [confirm, checked] = useState(false)
  const summary = proposal?.summary
  function send<T>(action: string, args: object) {
    return post<T>(session, '/grove/merge/' + action, { peer: other.node, ...args }, link.signal)
  }
  function relay(type: Incoming['type'], value: string) {
    link.port.postMessage({ merge: { type, value } })
  }
  useEffect(() => {
    function message(event: MessageEvent) {
      const data: Incoming = event.data?.merge
      if (!data || typeof data.value !== 'string' || data.value.length > 262144) return
      let next: Step
      if (data.type === 'invite' && step === 'start') next = 'received'
      else if (data.type === 'review' && step === 'invited') next = 'reviewed'
      else if (data.type === 'ready' && step === 'proposed') next = 'ready'
      else if (data.type === 'decision' && step === 'prepared') {
        setBusy(true)
        // Only deliver the signed decision for the plan this panel already staged.
        send('finish', { proof: data.value }).then(() => setStep('done')).catch(err =>
          tell(errorText(err) + ' 请从另一侧已切换节点复制恢复回执。')).finally(() => setBusy(false))
        return
      } else return
      remember(data.value); setStep(next); expand(true); checked(false)
    }
    link.port.addEventListener('message', message)
    return () => link.port.removeEventListener('message', message)
  }, [link, step, other.node, session])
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
    } catch (err) { tell(errorText(err)) }
    finally { setBusy(false) }
  }
  const approval = (step === 'reviewed' && proposal) || step === 'ready'
  const action = step === 'start' ? '邀请对方并入本 Grove' : step === 'received' ? '生成方案并发给对方' :
    step === 'reviewed' && !proposal ? '核对合并方案' : step === 'reviewed' ? '确认方案并预演' : step === 'ready' ? '确认合并并切换' : ''
  return <Panel title="合并 Grove" action={<button className="text-link" onClick={() => expand(!opened)}>{opened ? '收起' : '查看条件'}</button>}>
    {opened && <div className="stack">
      <p className="muted">仅限同一位个人管理员在两侧登录。需要全部成员在线、合计 3 至 7 台投票节点。生成方案会交换账号名、角色、公开身份和节点地址。普通服务共享无需合并。</p>
      {step === 'received' && <Notice tone="amber">{other.name} 邀请将当前 Grove 并入对方。</Notice>}
      {summary && <><strong>{summary.from} → {summary.name} · {summary.members} 台成员 · {summary.voters} 票，需 {Math.floor(summary.voters / 2) + 1} 票</strong>
        <div className="vote-actions">{summary.accounts.map(u => <Badge key={u.name} tone={u.admin ? 'amber' : 'neutral'}>{u.name} · {u.admin ? '管理员' : '操作员'}</Badge>)}</div>
        <span>方案有效至 {new Date(summary.expires * 1000).toLocaleTimeString()}，过期后请重新连接。</span></>}
      {approval && <>
        <Notice tone="amber">合并后两侧管理员可以管理全部节点，保留各节点服务和数据。两边将重新登录并重新配置恢复码。请先确认两侧投票节点的 Mesh 端口互通，浏览器连接无法证明节点间互通。</Notice>
        <label><input type="checkbox" checked={confirm} onChange={e => checked(e.target.checked)} /> 已核对两边的账号、投票节点与连通性</label>
      </>}
      {action ? <div><button className="btn btn-secondary" disabled={busy || (!!approval && !confirm)} onClick={advance}>
        {busy ? '正在核对…' : action}</button></div> :
        <strong>{['done', 'committed'].includes(step) ? '已提交，等待节点切换。请保持两侧页面打开，完成后重新登录。' : '等待对方面板确认，请保持本页面打开。'}</strong>}
      {status && <Notice tone="amber">{status}</Notice>}
    </div>}
  </Panel>
}

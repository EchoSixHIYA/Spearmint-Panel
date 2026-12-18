import { uiText } from './i18n'
import { useEffect, useRef, useState } from 'react'
import { GraftChannel } from './graft-channel'
import { answer, codeLimit, issue, mailbox, openAnswer, openInvite, returnInBrowser, type Identity, type Partner } from './graft-invite'
import { Icon, Notice, Panel } from './ui'
import './graft.css'

export type Connection = { initiator: boolean; channel: GraftChannel; port: MessagePort; remote: Partner }
type Step = { type: 'invite' | 'answer'; code: string; expires: number; origin?: string }
type Pending = { channel: GraftChannel; timer?: ReturnType<typeof setTimeout>; box?: BroadcastChannel;
  apply?: (code: string) => Promise<void>; remote?: Partner }

export function Code({ value, label }: { value: string; label: string }) {
  const [copied, set] = useState('')
  const field = useRef<HTMLTextAreaElement>(null)
  async function copy() {
    try { await navigator.clipboard.writeText(value); set(uiText("已复制")) }
    catch { field.current?.select(); set(uiText("已选中，请手动复制")) }
  }
  return <div className="graft-code">
    <textarea ref={field} readOnly aria-label={label} value={value} rows={2} onFocus={e => e.target.select()}/>
    <button className="btn btn-secondary" onClick={copy}><Icon name="copy"/>{copied || uiText("复制") + label}</button>
  </div>
}

export function GraftPairing({ me, connected, ended, merging = false }: {
  merging?: boolean
  me: Identity; connected: (link: Connection) => void; ended: (message: string) => void
}) {
  const [step, change] = useState<Step>()
  const [input, edit] = useState('')
  const [busy, setBusy] = useState('')
  const [error, warn] = useState('')
  const holder = useRef<Pending | undefined>(undefined)
  function dispose() {
    const old = holder.current
    holder.current = undefined
    clearTimeout(old?.timer)
    old?.box?.close()
    old?.channel.close()
  }
  function cancel(reason = '') {
    dispose()
    setBusy(''); warn(reason); change(undefined); edit('')
  }
  useEffect(() => dispose, [])
  async function start(receiving: boolean) {
    if (holder.current) return
    warn(''); setBusy(uiText("正在准备连接…"))
    let channel: GraftChannel
    try {
      channel = new GraftChannel(port => {
        const state = holder.current
        if (state?.channel !== channel || !state.remote) return
        clearTimeout(state.timer)
        state.box?.close()
        holder.current = undefined
        setBusy(uiText("正在核对双方身份…"))
        change(undefined)
        connected({ initiator: !receiving, channel, port, remote: state.remote })
      }, text => {
        if (holder.current?.channel === channel) cancel(text)
        else if (!holder.current) ended(text)
      })
    } catch { cancel(uiText("当前浏览器不支持 WebRTC，无法建立直连。")); return }
    const state: Pending = { channel }
    holder.current = state
    try {
      if (receiving) {
        const { peer, pending } = await openInvite(input, me)
        if (holder.current !== state) return
        state.remote = peer
        const code = await answer(pending, me, await channel.describe(peer.sdp))
        if (holder.current !== state) return
        change({ type: 'answer', origin: peer.origin, code, expires: pending.expires })
      } else {
        const { code, pending } = await issue(me, await channel.describe())
        if (holder.current !== state) return
        let processing = false
        state.apply = async value => {
          if (state !== holder.current || processing || state.remote) return
          processing = true
          warn('')
          try {
            const remote = await openAnswer(pending, value, me)
            if (state !== holder.current) return
            state.remote = remote
            setBusy(uiText("正在建立加密连接…"))
            await channel.complete(remote.sdp)
            if (state !== holder.current) return
            state.box?.postMessage('received')
            edit('')
          } catch (err) {
            if (state !== holder.current) return
            if (state.remote) cancel(uiText("回传信息不可用，请重新生成邀请。"))
            else warn(err instanceof Error ? err.message : uiText("回传码不可用。"))
          } finally { processing = false }
        }
        if (typeof BroadcastChannel !== 'undefined') {
          state.box = mailbox(pending.id)
          state.box.onmessage = e => { if (typeof e.data === 'string') void state.apply?.(e.data) }
        }
        change({ type: 'invite', code, expires: pending.expires })
      }
      edit(''); setBusy('')
    } catch (err) {
      if (state === holder.current) cancel(err instanceof DOMException ? uiText("浏览器无法建立连接，请重新生成邀请。") :
        err instanceof Error ? err.message : uiText("建立连接失败。"))
    }
  }
  useEffect(() => {
    const state = holder.current
    if (step && state) state.timer = setTimeout(() => {
      if (holder.current === state) cancel(uiText("邀请已过期，请重新生成。"))
    }, Math.max(0, step.expires - Date.now()))
    return () => clearTimeout(state?.timer)
  }, [step])

  const paste = (label: string) => <label className="field-label">{label}
    <textarea className="input" aria-label={label} maxLength={codeLimit} spellCheck={false} autoComplete="off" rows={2}
      placeholder={uiText("在此粘贴") + label} value={input} disabled={!!busy} onChange={e => { edit(e.target.value); warn('') }}/>
  </label>
  return <div className="stack graft-pair">
    {!step ? <div className="columns-2">
      <Panel className="pair-send" title={<><Icon name="arrow-up-right" size={18} />
        {merging ? uiText("邀请对方并入") : uiText("发出邀请")}</>}><div className="stack">
        <span className="muted">{merging ? uiText("保留当前集群的名称和身份。请在对方的合并页面输入邀请码。") : uiText("在对方的单次传输页面粘贴邀请码。请保持本页打开。")}</span>
        <div><button className="btn btn-primary" disabled={!!busy} onClick={() => start(false)}>{uiText("生成邀请码")}</button></div>
      </div></Panel>
      <Panel className="pair-receive" title={<><Icon name="download" size={18} />
        {merging ? uiText("接受并入") : uiText("收到邀请")}</>}><div className="stack">{paste(uiText("跨 Grove 邀请码"))}
        <div><button className="btn btn-primary" disabled={!input.trim() || !!busy} onClick={() => start(true)}>{uiText("接受邀请")}</button></div>
      </div></Panel>
    </div> : <Panel title={step.type === 'invite' ? uiText("等待对方接受") : uiText("回传连接信息")}
      action={<button className="text-link" onClick={() => cancel()}>{uiText("取消连接")}</button>}>
      <div className="stack">
        {step.type === 'invite' ? <>
          <Code label={uiText("邀请码")} value={step.code}/>
          <span className="muted">{uiText("仅发给可信管理员。对方在本浏览器回传后会自动连接，使用其他设备时请粘贴对方的回传码。")}</span>
          {paste(uiText("回传码"))}
          <div><button className="btn btn-primary" disabled={!input.trim() || !!busy}
            onClick={() => holder.current?.apply?.(input)}>{uiText("完成连接")}</button></div>
        </> : <>
          <div>{uiText("邀请来自")} <strong>{step.origin}</strong></div>
          {typeof BroadcastChannel !== 'undefined' && <div><button className="btn btn-primary"
            onClick={() => returnInBrowser(step.origin!, step.code)}>{uiText("在本浏览器回传")}</button></div>}
          <span className="muted">{uiText("如果邀请页在其他设备上，或无法打开上面的地址，请将回传码发给邀请方完成连接。")}</span>
          <Code label={uiText("回传码")} value={step.code}/>
        </>}
        <small className="muted">{uiText("本次邀请于")} {new Date(step.expires).toLocaleTimeString()} {uiText("失效，仅可使用一次。")}</small>
      </div>
    </Panel>}
    {busy && <div role="status">{busy}</div>}
    {error && <Notice tone="amber">{error}</Notice>}
    <small className="muted">{merging ? uiText("建议在同一台电脑上打开两侧面板。配对只用于核对身份和传递签名方案。") : uiText("建议在同一台电脑或同一局域网打开两个面板。连接后默认不共享任何服务，关闭页面或断开即结束共享。")}</small>
  </div>
}

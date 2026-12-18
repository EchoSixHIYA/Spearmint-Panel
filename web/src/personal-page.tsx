import { uiText } from './i18n'
import { useEffect, useState, type FormEvent } from 'react'
import { api, type Session } from './api'
import type { GroveInfo } from './grove-auth'
import { AuthStory, CopyValue, Notice } from './ui'
import { enter, requestChallenge, send } from './personal-login'
import { challengeRecord, enrollment, loginProof, panelOrigin, parseInvite, remember, savePersonal, unlock, usernameFormat,
  type Invitation, type Place, type Unlocked } from './personal'

function reason(error: unknown) { return error instanceof Error ? error.message : uiText("暂时无法完成操作。") }
const landing = '#/overview'
function openPanel() { location.replace(landing); location.reload() }

// A login crosses origins only in a user-opened window, over a private channel.
// Neither origin receives the other origin's session cookie, CSRF value or seed.
function connect(place: Place, account: Unlocked, invite?: Invitation) {
  const target = panelOrigin(place.origin)
  const nonce = crypto.randomUUID()
  const popup = window.open(target + '/#/personal-bridge?' + new URLSearchParams({ from: location.origin, nonce }), '_blank')
  if (!popup) throw Error(uiText("请允许浏览器打开目标 Grove 的面板。"))
  return new Promise<{ label: string; role?: string; recovery_code?: string }>((resolve, reject) => {
    const channel = new MessageChannel()
    let phase = 'ready'
    let node = ''
    function close() {
      clearTimeout(timeout)
      window.removeEventListener('message', ready)
      channel.port1.close()
    }
    function fail(error: unknown) { close(); reject(error) }
    const timeout = setTimeout(() => fail(Error(uiText("目标面板没有响应，请核对地址和版本。"))), 45000)
    function ready(event: MessageEvent) {
      if (event.origin !== target || event.source !== popup || event.data?.ready !== nonce || phase !== 'ready') return
      window.removeEventListener('message', ready)
      phase = 'connected'
      popup!.postMessage({ nonce, realm: place.realm, username: place.username, joining: !!invite }, target, [channel.port2])
    }
    window.addEventListener('message', ready)
    channel.port1.onmessage = async ({ data }) => {
      try {
        if (data.error) throw Error(String(data.error))
        if (phase === 'connected' && data.realm === place.realm && typeof data.node === 'string') {
          node = data.node
          phase = invite ? 'accepted' : 'challenge'
          channel.port1.postMessage(invite ? { enrollment: await enrollment(account, invite) } : { login: true })
        } else if (phase === 'challenge' && data.challenge) {
          phase = 'completed'
          channel.port1.postMessage({ proof: await loginProof(account, place, data.challenge, node) })
        } else if ((phase === 'completed' || phase === 'accepted') && data.done && typeof data.label === 'string') {
          if (invite && (typeof data.recovery_code !== 'string' || !/^[\w-]{43}$/.test(data.recovery_code)))
            throw Error(uiText("未收到有效的恢复码，请联系管理员。"))
          if (!invite && data.role !== 'node_admin' && data.role !== 'remote_operator') throw Error(uiText("目标面板没有返回成员角色。"))
          close(); resolve({ label: data.label, role: invite ? undefined : data.role, recovery_code: invite ? data.recovery_code : undefined })
        } else throw Error(uiText("目标面板返回了不匹配的登录信息。"))
      } catch (error) { fail(error) }
    }
  })
}

export function PersonalPage({ create, signedIn }: { create: boolean; signedIn: boolean }) {
  const [account, setAccount] = useState<Unlocked>()
  const [places, setPlaces] = useState<Place[]>([])
  const [value, setValue] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [recovery, setRecovery] = useState('')
  const [notice, setNotice] = useState('')
  const [backup, setBackup] = useState<File>()
  function lock() { setAccount(undefined); setPlaces([]); setValue(''); setError(''); setRecovery(''); setNotice('') }
  useEffect(() => {
    if (!account || busy) return
    const timer = setTimeout(lock, 5 * 60 * 1000)
    window.addEventListener('pagehide', lock)
    return () => { clearTimeout(timer); window.removeEventListener('pagehide', lock) }
  }, [account, busy])
  async function run(fn: () => Promise<void>) {
    setBusy(true); setError(''); setNotice('')
    try { await fn() } catch (error) { setError(reason(error)) } finally { setBusy(false) }
  }
  function open(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const fields = new FormData(event.currentTarget)
    void run(async () => {
      const password = String(fields.get('password'))
      if (create && fields.get('confirm') !== password) throw Error(uiText("两次密码不一致。"))
      if (backup && (backup.size === 0 || backup.size > 1024 * 1024)) throw Error(uiText("请使用个人账号导出的加密备份。"))
      const person = await unlock(String(fields.get('name')).trim(), password, create, await backup?.text())
      // A restored profile can use this panel even when the previous panel is offline.
      if (person.profile.places.length) {
        const info = await api<GroveInfo>('/auth/grove/info').catch(() => undefined)
        for (const p of person.profile.places) if (info?.node_id && !info.local_issuer && info.realm?.id === p.realm) p.origin = location.origin
      }
      if (create || backup) await savePersonal(person)
      setBackup(undefined)
      setAccount(person); setPlaces(person.profile.places)
    })
  }
  async function visit(place: Place, invite?: Invitation) {
    if (!account) return
    if (place.origin === location.origin) {
      const info = await api<GroveInfo>('/auth/grove/info')
      if (!info.realm || info.realm.id !== place.realm) throw Error(uiText("此面板不属于指定的 Grove。"))
      if (invite) {
        if (info.local_issuer) throw Error(uiText("新建 Grove 请直接打开邀请链接注册。"))
        const result = await send<{ recovery_code: string }>('/auth/grove/account/register', await enrollment(account, invite))
        setRecovery(result.recovery_code)
        await remember(account, { ...place, label: info.realm.name })
      } else {
        if (signedIn) {
          const session = await api<Session>('/session')
          if (session.display_name !== place.username || session.membership?.realm_id !== place.realm) throw Error(uiText("此面板已有其他账号登录，请先退出该账号。"))
        } else await enter(account, place, info)
        openPanel()
        return
      }
    } else {
      const result = await connect(place, account, invite)
      if (result.recovery_code) setRecovery(result.recovery_code)
      await remember(account, { ...place, label: result.label, role: result.role })
    }
    setPlaces(account.profile.places); setValue('')
    setNotice(invite ? uiText("已加入 Grove。请保存本次恢复码。") : uiText("已打开目标 Grove。"))
  }
  let target = ''
  try { target = parseInvite(value).origin } catch { /* typing */ }
  return <div className="auth-layout"><AuthStory /><div className="auth-form-wrap"><section className="auth-form-card">
    <h1>{account ? account.name + " " + uiText("的 Grove") : create ? uiText("注册个人账号") : uiText("我的 Grove")}</h1>
    {account ? <div className="grove-account-form">
      {places.length === 0 && <p className="auth-subtitle">{uiText("还没有加入 Grove。接受管理员邀请后，这里会显示你的成员身份。")}</p>}
      {places.map(place => <button key={JSON.stringify([place.realm, place.origin, place.username])} disabled={busy}
        className="btn btn-secondary personal-place" onClick={() => void run(() => visit(place))}>
        <span>{place.label}<small>{place.origin} · {place.username}</small></span>
        <span>{place.role === 'node_admin' ? uiText("管理员") : place.role === 'remote_operator' ? uiText("操作员") : uiText("进入")} ↗</span>
      </button>)}
      <label className="field-label">{uiText("加入其他 Grove")}<input value={value} onChange={e => setValue(e.target.value)} type="password"
        autoComplete="off" className="input" placeholder={uiText("粘贴账号邀请链接")} /></label>
      <button disabled={!value || busy} className="btn btn-primary" onClick={() => void run(async () => {
        const { code, ...place } = parseInvite(value)
        await visit({ ...place, label: '' }, { ...place, code })
      })}>{uiText("接受邀请")} {target && '· ' + target}</button>
      {notice && <Notice tone="green">{notice}</Notice>}
      {recovery && <div className="grove-account-secret"><strong>{uiText("账号恢复码")}</strong><CopyValue value={recovery} /></div>}
      <div className="auth-links"><button disabled={busy} className="text-link" onClick={() => {
        const url = URL.createObjectURL(new Blob([account.previous!], { type: 'application/json' }))
        const link = document.createElement('a')
        link.href = url; link.download = 'Spearmint-' + account.name + '.json'; link.click()
        setTimeout(() => URL.revokeObjectURL(url), 1000)
      }}>{uiText("导出加密备份")}</button>
      <button disabled={busy} className="text-link" onClick={lock}>{uiText("锁定个人账号")}</button></div>
    </div> : <>
      <p className="auth-subtitle">{uiText("个人账号加密保存在本浏览器，只有接受邀请后才能访问对应 Grove。请保存各 Grove 的恢复码。")}</p>
      <form className="auth-form" onSubmit={open}>
        <label className="field-label">{uiText("个人账号")}<input className="input" name="name" pattern="[a-z0-9][a-z0-9._\-]{0,63}" autoComplete="username" required /></label>
        <label className="field-label">{uiText("密码")}<input className="input" type="password" name="password" autoComplete={create ? 'new-password' : 'current-password'} minLength={12} maxLength={256} placeholder={uiText("至少 12 个字符")} required /></label>
        {create && <label className="field-label">{uiText("确认密码")}<input className="input" type="password" name="confirm" autoComplete="new-password" required /></label>}
        {!create && <details><summary>{uiText("在新浏览器恢复个人账号")}</summary>
          <input className="input" type="file" accept=".json" onChange={e => setBackup(e.target.files?.[0])} />
          <small>{uiText("选取加密备份，填写原个人账号和密码。现有账号不会被覆盖。")}</small>
        </details>}
        <button className="btn btn-primary btn-full" disabled={busy}>{create ? uiText("创建个人账号") : backup ? uiText("恢复并登录") : uiText("登录个人账号")}</button>
      </form></>}
    {error && <Notice tone="red">{error}</Notice>}
    <div className="auth-links"><a href={signedIn ? landing : '#/signin'} className="text-link">{signedIn ? uiText("返回面板") : uiText("返回登录")}</a>
      {!account && <a className="text-link" href={create ? '#/personal' : '#/personal/new'}>{create ? uiText("已有个人账号") : uiText("注册个人账号")}</a>}</div>
  </section></div></div>
}

export function GroveBridge({ signedIn }: { signedIn: Session | null }) {
  const [message, setMessage] = useState(uiText("正在连接 Grove…"))
  const [confirm, setConfirm] = useState<() => void>()
  useEffect(() => {
    const params = new URLSearchParams(location.hash.split('?')[1])
    const nonce = params.get('nonce')
    let source: string
    try { source = panelOrigin(params.get('from') || '') } catch { setMessage(uiText("面板来源无效。")); return }
    if (!window.opener || !nonce) { setMessage(uiText("请从个人账号页进入。")); return }
    const opener = window.opener
    let channel: MessagePort | undefined
    async function start(event: MessageEvent) {
      if (event.origin !== source || event.source !== opener || !event.ports[0] || event.data?.nonce !== nonce) return
      window.removeEventListener('message', start)
      window.opener = null
      const port = event.ports[0]
      channel = port
      const { username, realm, joining } = event.data
      function fail(error: unknown) { port.postMessage({ error: reason(error) }); setMessage(reason(error)); port.close() }
      try {
        const info = await api<GroveInfo>('/auth/grove/info')
        if (typeof username !== 'string' || !usernameFormat.test(username) || typeof joining !== 'boolean'
          || info.realm?.id !== realm || !info.node_id || info.local_issuer) throw Error(uiText("面板与邀请不匹配，或需要更新此面板。"))
        if (signedIn && (joining || signedIn.membership?.realm_id !== realm || signedIn.display_name !== username))
          throw Error(uiText("目标面板已有其他登录，请先退出目标面板。"))
        const label = info.realm!.name
        const binding = 'spearmint.personal.source:' + JSON.stringify([source, realm, username])
        if (joining || localStorage.getItem(binding) !== 'paired') {
          setMessage(source + " " + uiText("请求") + (joining ? uiText("接受账号邀请") : uiText("登录")) + ' · ' + label + ' / ' + username)
          await new Promise<void>(resolve => setConfirm(() => resolve))
          setConfirm(undefined)
          setMessage(uiText("正在连接 Grove…"))
        }
        let phase = joining ? 'register' : 'login'
        let expected = ''
        port.onmessage = async ({ data }) => {
          const action = phase
          phase = 'finished'
          try {
            if (action === 'register' && data.enrollment?.username === username) {
              const result = await send<{ recovery_code: string }>('/auth/grove/account/register', data.enrollment)
              localStorage.setItem(binding, 'paired')
              port.postMessage({ done: true, label, recovery_code: result.recovery_code })
              setMessage(uiText("已加入 Grove，请返回个人账号页保存恢复码并进入。"))
            } else if (action === 'login' && data.login) {
              const challenge = await requestChallenge(username)
              expected = challengeRecord(challenge)
              phase = 'sign'; port.postMessage({ challenge })
              return
            } else if (action === 'sign' && data.proof?.grant?.record === expected) {
              const session = await send<Session>('/auth/grove/device/login', { grant: data.proof.grant, approvals: [] })
              localStorage.setItem(binding, 'paired')
              port.postMessage({ done: true, label, role: session.role })
              openPanel()
            } else throw Error(uiText("此登录请求已失效。"))
            port.close()
          } catch (error) { fail(error) }
        }
        port.postMessage({ realm, node: info.node_id })
      } catch (error) { fail(error) }
    }
    window.addEventListener('message', start)
    opener.postMessage({ ready: nonce }, source)
    return () => { window.removeEventListener('message', start); channel?.close() }
  }, [signedIn])
  return <div className="initial-connection"><p role="status">{message}</p>
    {confirm && <button className="btn btn-primary" onClick={confirm}>{uiText("确认并继续")}</button>}
    <a className="text-link" href="#/signin">{uiText("返回面板")}</a></div>
}

import { uiText } from './i18n'
import { useEffect, useState, type FormEvent } from 'react'
import { ApiError, api, type Session } from './api'
import { AuthStory, CopyValue, Modal, Notice } from './ui'
import { activationCode, enrollment, inviteLink, personalExists, remember, savePersonal, unlock, type Invitation } from './personal'
import type { GroveInfo } from './grove-auth'

export type AccountAction = 'invite' | 'create' | 'assist' | 'recovery-code' | 'bind-device'
type AccountResult = { code?: string; recovery_code?: string; activation_required?: boolean; member_id?: string }

const usernamePattern = '[a-z0-9][a-z0-9._\\-]{0,63}'
const codePattern = '[A-Za-z0-9_\\-]{43}'

const actionLabels: Record<AccountAction, string> = {
  get invite() { return uiText("邀请注册") },
  get create() { return uiText("创建账号") },
  get assist() { return uiText("生成账号重置码") },
  get 'recovery-code'() { return uiText("生成账号恢复码") },
  get 'bind-device'() { return uiText("绑定登录设备") },
}

function field(data: FormData, name: string) {
  return String(data.get(name) ?? '')
}

function post(path: string, body: object, session?: Session) {
  return api<AccountResult>(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', ...(session ? { 'X-CSRF-Token': session.csrf_token } : {}) },
    body: JSON.stringify(body),
  })
}

function RecoveryCode({ value }: { value: string }) {
  return <div className="grove-account-secret"><strong>{uiText("账号恢复码")}</strong><CopyValue value={value} />
    <small>{uiText("仅显示一次。更换浏览器或清除网站数据后，可用它恢复此 Grove 的登录。")}</small></div>
}

export function GroveAccountDialog({ action, username, role, realmId, session, onClose, onUnauthorized, deviceBound = false }:  {
  realmId?: string
  action: AccountAction; username?: string; role?: string; session: Session; deviceBound?: boolean; onClose: () => void; onUnauthorized: () => void
}) {
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<AccountResult>()
  const [submittedName, setSubmittedName] = useState(username)
  const selectRole = action === 'create' || action === 'invite'

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    const name = username || field(data, 'username').trim()
    setPending(true); setError('')
    try {
      const body = action === 'bind-device' ? {} : action === 'recovery-code' ? { current_password: field(data, 'password') || null }
        : { username: name, ...(selectRole && { role: field(data, 'role') }),
          ...(action === 'create' && { password: field(data, 'password') }) }
      const path = action === 'bind-device' ? '/auth/grove/device/bind'
        : action === 'recovery-code' ? '/auth/grove/account/recovery-code' : '/grove/accounts/' + action
      setResult(await post(path, body, session))
      setSubmittedName(name)
      window.dispatchEvent(new Event('spearmint:refresh'))
    } catch (failure) {
      if (failure instanceof ApiError && failure.status === 401) onUnauthorized()
      else setError(failure instanceof Error ? failure.message : uiText("暂时无法确认账号变更。"))
    } finally { setPending(false) }
  }

  return <Modal title={actionLabels[action]} onClose={() => { if (!pending) onClose() }}>
    {result ? <div className="grove-account-form">
      {submittedName && <strong>{submittedName}</strong>}
      {action === 'create' && <Notice tone="green">{result.activation_required
        ? uiText("账号已预留。请在 24 小时内用「初始密码激活」设置个人密码。")
        : uiText("账号已创建。首次登录时请按页面提示设置验证器。")}</Notice>}
      {result.activation_required && <CopyValue value={location.origin + '/#/grove-activate?username=' + submittedName} />}
      {action === 'bind-device' && <Notice tone="green">{uiText("登录设备已绑定。请使用设备签名重新登录。")}</Notice>}
      {result.code && <div className="grove-account-secret">
        {action === 'invite' && submittedName && realmId && <>
          <strong>{uiText("账号邀请链接")}</strong><CopyValue value={inviteLink(submittedName, result.code, realmId)} />
          <small>{uiText("只能访问本机的链接请换成受邀人能打开的同一 Grove 面板地址。")}</small>
        </>}
        <strong>{action === 'invite' ? uiText("一次性邀请码") : uiText("一次性账号重置码")}</strong>
        <CopyValue value={result.code} />
        <small>{action === 'invite' ? uiText("邀请码 24 小时内有效。请把账号名和邀请码交给受邀人，在任一已更新的 Grove 面板选择「接受账号邀请」。")
          : uiText("重置码 30 分钟内有效。请交给账号持有人，在登录页选择「忘记密码」。")}</small>
      </div>}
      {result.recovery_code && <RecoveryCode value={result.recovery_code} />}
      <div className="button-row"><button className="btn btn-primary" onClick={onClose}>{uiText("完成")}</button></div>
    </div> : <form className="grove-account-form" onSubmit={submit}>
      {selectRole && <>
        <label className="field-label">{uiText("账号")}<input name="username" className="input" defaultValue={username} readOnly={!!username}
          autoCapitalize="none" spellCheck={false} autoComplete="off" pattern={usernamePattern} maxLength={64} required /></label>
        <label className="field-label">{uiText("角色")}<select name="role" className="input" defaultValue={role || 'remote_operator'}>
          <option value="remote_operator">{uiText("操作员")}</option><option value="node_admin">{uiText("管理员")}</option>
        </select></label>
      </>}
      {action === 'create' && <label className="field-label">{uiText("初始密码")}<input name="password" className="input" type="password"
        placeholder={uiText("至少 12 个字符")} autoComplete="new-password" minLength={12} maxLength={256} required /></label>}
      {action === 'assist' && <p>{uiText("为")} <strong>{username}</strong> {uiText("生成一次性重置码，账号持有人可自行设置新密码。")}</p>}
      {action === 'recovery-code' && <>
        <p>{uiText("生成后，之前的账号恢复码会失效。")}</p>
        {!deviceBound && <label className="field-label">{uiText("当前 Grove 密码")}<input name="password" className="input" type="password" autoComplete="current-password" maxLength={256} required /></label>}
      </>}
      {action === 'bind-device' && <><p>{uiText("绑定本次 Grove 登录使用的设备公钥。")}</p>
        <label><input type="checkbox" required /> {uiText("我已保存账号恢复码")}</label></>}
      {error && <Notice tone="red">{error}</Notice>}
      <div className="button-row"><button className="btn btn-primary" disabled={pending}>{pending ? uiText("正在等待 Grove 确认…") : actionLabels[action]}</button></div>
    </form>}
  </Modal>
}

export function GroveAccountAccess({ mode }: { mode: 'register' | 'activate' | 'reset' }) {
  const joining = mode !== 'reset'
  const initial = mode === 'activate'
  const title = initial ? uiText("初始密码激活") : joining ? uiText("接受账号邀请") : uiText("恢复 Grove 账号")
  const [fields] = useState(() => new URLSearchParams(location.hash.split('?')[1]))
  const [name, setName] = useState(fields.get('username') || '')
  const [info, setInfo] = useState<GroveInfo>()
  const [result, setResult] = useState<AccountResult>()
  const [pending, setPending] = useState(false)
  const [error, setError] = useState('')
  const [personal, setPersonal] = useState('')
  const existing = !info?.local_issuer && personalExists(personal || name)
  useEffect(() => {
    document.title = title + ' · Spearmint'
    if (location.hash.includes('?')) history.replaceState(null, '', location.hash.split('?')[0])
    api<GroveInfo>('/auth/grove/info').then(setInfo).catch(() => setError(uiText("暂时无法读取 Grove 信息。")))
  }, [title])

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    const data = new FormData(event.currentTarget)
    setPending(true); setError('')
    try {
      if (!info?.realm || !info.account_management) throw Error(uiText("此面板暂时无法确认账号邀请。"))
      const realm = info.realm.id
      const username = name.trim()
      const password = field(data, 'password')
      if (!existing && password !== field(data, 'confirm')) throw Error(uiText("两次密码不一致。"))
      if (fields.has('realm') && fields.get('realm') !== realm) throw Error(uiText("邀请不属于当前 Grove，请从原链接打开。"))
      let code = field(data, 'code').trim()
      if (initial) {
        if (password === field(data, 'code')) throw Error(uiText("请设置与初始密码不同的个人密码。"))
        code = await activationCode(realm, username, field(data, 'code'))
      }
      if (info.local_issuer) {
        setResult(await post('/auth/grove/account/register', { username, code, password }))
        return
      }
      const entry: Invitation = { realm, username, code, origin: location.origin }
      const account = await unlock(personal || username, password, !existing)
      const rotation = joining ? undefined : crypto.randomUUID()
      const payload = await enrollment(account, entry, rotation)
      if (!existing) await savePersonal(account)
      const activated = await post('/auth/grove/account/' + (joining ? 'register' : 'reset'), payload)
      setResult(activated)
      await remember(account, { realm, label: info.realm.name, origin: location.origin, username, memberId: activated.member_id, rotation })
    } catch (failure) {
      setError(failure instanceof Error ? failure.message : uiText("暂时无法确认，请稍后再试。"))
    } finally { setPending(false) }
  }

  return <div className="auth-layout"><AuthStory /><div className="auth-form-wrap">
    <section className="auth-form-card" aria-labelledby="grove-account-heading">
      <h1 id="grove-account-heading">{title}</h1>
      {result ? <div className="grove-account-form">
        <div className="auth-success" role="status">{joining ? uiText("Grove 账号已激活。") : uiText("此 Grove 的账号已恢复。")}</div>
        {result.recovery_code && <RecoveryCode value={result.recovery_code} />}
        <a className="btn btn-primary btn-full" href="#/signin">{uiText("返回登录")}</a>
      </div> : <>
        <p className="auth-subtitle">{info?.realm?.name} · {initial ? uiText("初始密码仅用于激活，有效期 24 小时。") : joining
          ? uiText("管理员邀请你成为此 Grove 的成员。") : uiText("使用账号恢复码或管理员发给你的重置码。")}</p>
        <form className="grove-account-form" onSubmit={submit}>
          <label className="field-label">{uiText("Grove 账号")}<input name="username" className="input" autoCapitalize="none" autoComplete="username"
            value={name} onChange={event => setName(event.target.value)} pattern={usernamePattern} maxLength={64} required /></label>
          <label className="field-label">{initial ? uiText("初始密码") : joining ? uiText("邀请码") : uiText("恢复码或重置码")}
            <input name="code" className="input" type="password" autoComplete="off" defaultValue={fields.get('code') || ''}
              minLength={initial ? 12 : 43} maxLength={initial ? 256 : 43} pattern={initial ? undefined : codePattern} required />
          </label>
          {info && !info.local_issuer && <details open={!joining && existing || undefined}><summary>{uiText("使用其他个人账号")}</summary>
            {!joining && <small>{uiText("忘记本机个人密码时，请换一个新的个人账号名来恢复该成员的登录。原账号下其他 Grove 不受影响。")}</small>}
            <input className="input" placeholder={uiText("默认为上方用户名")} aria-label={uiText("个人账号")} value={personal}
              onChange={event => setPersonal(event.target.value)} maxLength={64} pattern={usernamePattern} />
          </details>}
          <label className="field-label">{existing ? uiText("已有个人账号密码") : uiText("设置密码")}<input name="password" className="input" type="password"
            autoComplete={existing ? 'current-password' : 'new-password'} minLength={12} maxLength={256} placeholder={uiText("至少 12 个字符")} required /></label>
          {!existing && <label className="field-label">{uiText("确认密码")}<input type="password" className="input" name="confirm" autoComplete="new-password" required /></label>}
          {info && !info.local_issuer && <small>{uiText("个人账号加密保存在本浏览器。请保存激活后的恢复码。")}</small>}
          {error && <Notice tone="red">{error}</Notice>}
          <button className="btn btn-primary btn-full" disabled={pending || !info?.account_management}>{pending ? uiText("正在等待 Grove 确认…") : joining ? uiText("激活账号") : uiText("恢复账号")}</button>
        </form>
      </>}
      <div className="auth-links">{!result && <a className="text-link" href="#/signin">{uiText("返回登录")}</a>}
        {info && !info.local_issuer && <a className="text-link" href="#/personal">{uiText("我的个人账号")}</a>}</div>
    </section>
  </div></div>
}

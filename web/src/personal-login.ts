import { uiText } from './i18n'
import { api, type Session } from './api'
import type { GroveInfo } from './grove-auth'
import { loginProof, personalName, remember, unlock, type Challenge, type Place, type Unlocked } from './personal'

export function send<T>(url: string, data: object) {
  return api<T>(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data) })
}

export function requestChallenge(username: string) {
  return send<Challenge>('/auth/grove/device/challenge', { username, session_authorization: true })
}

export async function enter(account: Unlocked, place: Place, info: GroveInfo) {
  if (!info.node_id || info.realm?.id !== place.realm || place.origin !== location.origin) throw Error(uiText("请选择该 Grove 的面板。"))
  const proof = await loginProof(account, place, await requestChallenge(place.username), info.node_id)
  const session = await send<Session>('/auth/grove/device/login', proof)
  if (place.role !== session.role) {
    try { await remember(account, { ...place, role: session.role }) }
    catch { /* An out-of-date label must not interrupt an established session. */ }
  }
  return session
}

export async function personalLogin(info: GroveInfo | undefined, name: string, password: string) {
  if (!info?.realm) return null
  const personal = personalName(info.realm.id, name) || (info.login_predecessor && personalName(info.login_predecessor, name))
  if (!personal) return null
  const account = await unlock(personal, password)
  let place = account.profile.places.find(p => p.realm === info.realm!.id && p.username === name)
  if (!place && info.login_predecessor) {
    const old = account.profile.places.find(p => p.realm === info.login_predecessor && p.username === name)
    if (old) place = { ...old, keyRealm: old.keyRealm || old.realm, realm: info.realm.id, label: info.realm.name, role: undefined }
  }
  if (!place) throw Error(uiText("这个个人账号还没有加入本 Grove。请先接受账号邀请。"))
  return enter(account, { ...place, origin: location.origin }, info)
}

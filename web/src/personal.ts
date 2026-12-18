import { uiText } from './i18n'
// A browser identity owns a distinct signing key for each membership.
// No password, device seed or reusable login grant is sent to another panel.
const enc = new TextEncoder()
const prefix = 'spearmint.personal.v1:'
const rounds = 600_000
function url64(bytes: Uint8Array) {
  let text = ''
  for (let i = 0; i < bytes.length; i += 16384) text += String.fromCharCode(...bytes.subarray(i, i + 16384))
  return btoa(text).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}
const raw = (value: string) => Uint8Array.from(atob(value.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
const random = (length: number) => crypto.getRandomValues(new Uint8Array(length))
const encoded = (data: unknown) => enc.encode(JSON.stringify(data))
const hash = async (bytes: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
const hex = (bytes: Uint8Array) => Array.from(bytes, n => n.toString(16).padStart(2, '0')).join('')

export type Place = { realm: string; label: string; origin: string; username: string; role?: string; memberId?: string; rotation?: string; keyRealm?: string }
type Envelope = { salt: string; iv: string; body: string }
type Profile = { root: string; places: Place[] }
export type Unlocked = { name: string; profile: Profile; key: CryptoKey; salt: string; previous: string | null }
export type Invitation = { realm: string; username: string; origin: string; code: string }
export const usernameFormat = /^[a-z0-9][a-z0-9._-]{0,63}$/
export function panelOrigin(value: string) {
  const url = new URL(value)
  if (url.protocol !== 'https:' || url.username || url.password || value !== url.origin) throw Error(uiText("请输入完整的 HTTPS 面板地址。"))
  return url.origin
}

export function inviteLink(username: string, code: string, realm: string) {
  return location.origin + '/#/grove-register?' + new URLSearchParams({ realm, username, code })
}

export function parseInvite(value: string): Invitation {
  try {
    const url = new URL(value.trim())
    if (url.username || url.password || url.pathname !== '/' || url.search || !url.hash.startsWith('#/grove-register?')) throw Error()
    const params = new URLSearchParams(url.hash.split('?')[1])
    const realm = params.get('realm') || '', username = params.get('username') || '', code = params.get('code') || ''
    if (!/^grv1-[a-f0-9]{32}$/.test(realm) || !usernameFormat.test(username) || !/^[\w-]{43}$/.test(code)) throw Error()
    return { realm, username, origin: panelOrigin(url.origin), code }
  } catch { throw Error(uiText("请粘贴管理员发送的完整账号邀请链接。")) }
}

async function derive(password: string, salt: Uint8Array<ArrayBuffer>) {
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits'])
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', iterations: rounds, salt }, base, 256))
}

export async function activationCode(realm: string, name: string, password: string) {
  return url64(await derive(password, encoded(['spearmint.activation.v1', realm, name])))
}

export function personalExists(name: string) {
  try { return usernameFormat.test(name) && !!localStorage.getItem(prefix + name) } catch { return false }
}

export function personalName(realm: string, username: string) {
  try { return localStorage.getItem(prefix + realm + ':' + username) } catch { return null }
}

export async function unlock(name: string, password: string, create = false, backup?: string): Promise<Unlocked> {
  if (!usernameFormat.test(name) || password.length < 12 || password.length > 256) throw Error(uiText("请核对用户名和密码，密码至少 12 个字符。"))
  const previous = localStorage.getItem(prefix + name)
  if (create && previous) throw Error(uiText("此浏览器已登记该个人账号，请直接登录。"))
  if (backup && previous) throw Error(uiText("本浏览器已有同名个人账号，不能覆盖。"))
  if (!previous && !create && !backup) throw Error(uiText("此浏览器还没有这个个人账号，请先注册或恢复。"))
  const saved: Envelope | null = backup || previous ? JSON.parse(backup || previous!) : null
  if (backup && (!saved || typeof saved.iv !== 'string' || typeof saved.body !== 'string' || typeof saved.salt !== 'string'))
    throw Error(uiText("个人账号备份无效。"))
  const salt = saved?.salt || url64(random(16))
  const key = await crypto.subtle.importKey('raw', await derive(password, raw(salt)), 'AES-GCM', false, ['encrypt', 'decrypt'])
  let profile: Profile
  try {
    profile = saved ? JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({
      name: 'AES-GCM', iv: raw(saved.iv), additionalData: enc.encode(prefix + name),
    }, key, raw(saved.body)))) : { root: url64(random(32)), places: [] }
  } catch { throw Error(uiText("个人账号密码不正确或本地资料损坏。")) }
  if (!profile || raw(profile.root).length !== 32 || !Array.isArray(profile.places)) throw Error(uiText("个人账号资料不完整。"))
  for (const p of profile.places) {
    if (!/^grv1-[a-f0-9]{32}$/.test(p.realm) || !usernameFormat.test(p.username) || typeof p.label !== 'string'
      || p.memberId && !/^usr1-[a-f0-9]{32}$/.test(p.memberId)) throw Error(uiText("备份中的成员资料无效。"))
    panelOrigin(p.origin)
  }
  return { name, profile, key, salt, previous }
}

export async function savePersonal(account: Unlocked, changed?: Place) {
  const { name, key, profile, salt } = account
  const iv = random(12)
  const body = url64(new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv,
    additionalData: enc.encode(prefix + name) }, key, encoded(profile))))
  const value = JSON.stringify({ salt, iv: url64(iv), body })
  if (localStorage.getItem(prefix + name) !== account.previous) throw Error(uiText("账号资料已在另一标签页更新，请重新登录。"))
  localStorage.setItem(prefix + name, value)
  account.previous = value
  for (const place of changed ? [changed] : profile.places) {
    localStorage.setItem(prefix + place.realm + ':' + place.username, account.name)
  }
}

async function keyFor(account: Unlocked, purpose: string[]) {
  const master = await crypto.subtle.importKey('raw', raw(account.profile.root), 'HKDF', false, ['deriveBits'])
  const secret = await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: enc.encode(prefix), info: encoded(purpose) }, master, 256)
  // RFC 8410 OneAsymmetricKey containing a 32-byte Ed25519 seed.
  const bytes = new Uint8Array([48,46,2,1,0,48,5,6,3,43,101,112,4,34,4,32,...new Uint8Array(secret)])
  const key = await crypto.subtle.importKey('pkcs8', bytes, 'Ed25519', true, ['sign'])
  return { key, publicKey: (await crypto.subtle.exportKey('jwk', key)).x! }
}

async function sign(key: CryptoKey, kind: string, value: object) {
  const bytes = encoded(value)
  const message = new Uint8Array([...enc.encode('Spearmint-Grove ' + kind + ' v1\0'), ...await hash(bytes)])
  return { record: url64(bytes), signature: url64(new Uint8Array(await crypto.subtle.sign('Ed25519', key, message))) }
}

export async function enrollment(account: Unlocked, invite: Invitation, rotation?: string) {
  const { realm, username, code } = invite
  const device = await keyFor(account, ['login', realm, username, rotation || ''])
  if (rotation) return { username, code, device_key: device.publicKey }
  const person = await keyFor(account, ['person'])
  const signed = await sign(person.key, 'personal-membership', {
    realm_id: realm, username, device_key: device.publicKey, ticket: hex(await hash(enc.encode(code))),
  })
  return { username, code, device_key: device.publicKey, person: { public_key: person.publicKey, ...signed } }
}

export type Challenge = { identity: unknown[]; scopes: string[]; source: string; session_until: number; expires_at: number; issued_at: number; seed_executor: null; joining: null }
export function challengeRecord(challenge: Challenge) { return url64(encoded(challenge)) }

export async function loginProof(account: Unlocked, place: Place, challenge: Challenge, node: string) {
  const keyRealm = place.keyRealm || place.realm
  const member = place.memberId || 'usr1-' + hex(await hash(enc.encode(keyRealm + '\0account:' + place.username))).slice(0, 32)
  if (challenge.identity[0] !== place.realm || challenge.identity[1] !== member ||
      challenge.source !== node || !/^spm1-[a-f0-9]{64}$/.test(node) ||
      !challenge.scopes.includes('signin') || !challenge.session_until || challenge.seed_executor !== null ||
      challenge.joining !== null || challenge.expires_at - challenge.issued_at !== 300) {
    throw Error(uiText("登录请求与目标 Grove 或账号不一致。"))
  }
  const { key } = await keyFor(account, ['login', keyRealm, place.username, place.rotation || ''])
  return { grant: await sign(key, 'administrator-delegation', challenge), approvals: [] }
}

export async function remember(account: Unlocked, place: Place) {
  panelOrigin(place.origin)
  account.profile.places = [place, ...account.profile.places.filter(p => p.realm !== place.realm || p.username !== place.username)]
  await savePersonal(account, place)
}

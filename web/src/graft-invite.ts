import { uiText } from './i18n'
import { panelOrigin } from './personal'
import type { Session } from './api'
import { post, type Endpoint } from './graft'

export const codeLimit = 32768
const lifetime = 5 * 60_000
const encoder = new TextEncoder()
const prefix = 'spmt-graft1'
const reply = 'spmt-return1'
const route = '#/graft-return/'
const idPattern = /^[a-f0-9]{32}$/

type Description = { sdp: string; expires: number; attestation: unknown }
type Ticket = { id: string; key: CryptoKey; expires: number }
export type Identity = { realm: string; node: string; session: Session; merging?: boolean }
export type Partner = Endpoint & { origin: string }
const proofPath = '/grove/federation/proof'

async function binding(kind: string, challenge: string, sdp: string, expires: number, merging = false) {
  const bytes = encoder.encode(JSON.stringify(merging ? ['grove-merge', expires, sdp] : [expires, sdp]))
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))
  return { kind: kind === prefix ? 'invite' : 'answer', challenge,
    digest: Array.from(hash, n => n.toString(16).padStart(2, '0')).join('') }
}

function encode(bytes: Uint8Array) {
  return btoa(String.fromCharCode(...bytes)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}

function decode(encoded: string) {
  if (!/^[\w-]+$/.test(encoded) || encoded.length > codeLimit) throw Error()
  const bytes = Uint8Array.from(atob(encoded.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))
  if (encode(bytes) !== encoded) throw Error()
  return bytes
}

function parts(text: string, kind: string) {
  if (text.length > codeLimit) throw Error()
  const fields = text.trim().split('.')
  if (fields[0] !== kind || !idPattern.test(fields[1]) || fields.length !== (kind === prefix ? 4 : 3)) throw Error()
  return fields
}

async function ticket(id: string, secret: string) {
  const raw = decode(secret)
  if (raw.length !== 32) throw Error()
  return { id, key: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']) }
}

async function seal(kind: string, ticket: Ticket, me: Identity, sdp: string) {
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const additionalData = encoder.encode(kind + '.' + ticket.id)
  const attestation = await post(me.session, proofPath, {
    action: 'sign', ...await binding(kind, ticket.id, sdp, ticket.expires, me.merging)
  })
  const plain = JSON.stringify({ sdp, expires: ticket.expires, attestation })
  const bytes = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData }, ticket.key, encoder.encode(plain))
  const combined = new Uint8Array(iv.length + bytes.byteLength)
  combined.set(iv)
  combined.set(new Uint8Array(bytes), iv.length)
  if (combined.length > 23000) throw Error(uiText("连接信息过长，请减少同时启用的网络接口后重试。"))
  return encode(combined)
}

async function unseal(kind: string, { id, key }: Pick<Ticket, 'id' | 'key'>, value: string, me: Identity) {
  let data: Description
  try {
    const bytes = decode(value)
    const additionalData = encoder.encode(kind + '.' + id)
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(0, 12), additionalData }, key, bytes.slice(12))
    data = JSON.parse(new TextDecoder().decode(plain))
    if (!Number.isSafeInteger(data.expires) || data.expires > Date.now() + lifetime + 30000 ||
        typeof data.sdp !== 'string' || data.sdp.match(/^m=/gm)?.length !== 1 ||
        !/^m=application \d+ UDP\/DTLS\/SCTP webrtc-datachannel\r?$/m.test(data.sdp)) throw Error()
  } catch { throw Error(kind === prefix ? uiText("邀请码无效或不完整。") : uiText("回传码与本次邀请不匹配。")) }
  if (Date.now() >= data.expires) throw Error(uiText("邀请已过期，请重新生成。"))
  const partner = await post<Partner>(me.session, proofPath, {
    action: 'verify', attestation: data.attestation, ...await binding(kind, id, data.sdp, data.expires, me.merging)
  })
  panelOrigin(partner.origin)
  if (me.realm === partner.realm || me.node === partner.node) throw Error(uiText("请连接另一个独立的 Grove。"))
  return { ...partner, sdp: data.sdp, expires: data.expires }
}

// The complete invitation is a bearer secret. Only its holder can decrypt the
// return code. Neither a login token nor a persistent Grove key leaves the panel.
export async function issue(me: Identity, sdp: string) {
  const id = crypto.randomUUID().replaceAll('-', '')
  const secret = encode(crypto.getRandomValues(new Uint8Array(32)))
  const pending = { ...await ticket(id, secret), expires: Date.now() + lifetime }
  const code = [prefix, id, secret, await seal(prefix, pending, me, sdp)].join('.')
  return { pending, code }
}

export async function openInvite(text: string, me: Identity) {
  let pending, payload
  try {
    const [, id, secret, value] = parts(text, prefix)
    pending = await ticket(id, secret)
    payload = value
  } catch { throw Error(uiText("请粘贴完整的跨 Grove 连接邀请码。")) }
  const peer = await unseal(prefix, pending, payload, me)
  return { peer, pending: { ...pending, expires: peer.expires } }
}

export async function answer(pending: Ticket, me: Identity, sdp: string) {
  return [reply, pending.id, await seal(reply, pending, me, sdp)].join('.')
}

export async function openAnswer(pending: Ticket, text: string, me: Identity) {
  let payload
  try {
    const [, id, value] = parts(text, reply)
    if (id !== pending.id) throw Error()
    payload = value
  } catch { throw Error(uiText("请粘贴与本次邀请对应的回传码。")) }
  const peer = await unseal(reply, pending, payload, me)
  if (peer.expires !== pending.expires) throw Error(uiText("回传码与本次邀请不匹配。"))
  return peer
}

// Optional same-browser handoff. No opener, credentials or invitation in the
// fragment. The initiating tab alone can consume the encrypted response.
export function mailbox(id: string) {
  return new BroadcastChannel('spearmint-graft-' + id)
}
export function returnInBrowser(origin: string, code: string) {
  parts(code, reply)
  window.open(panelOrigin(origin) + '/' + route + code, '_blank', 'noopener,noreferrer')
}
export function deliverReturn() {
  if (!location.hash.startsWith(route)) return false
  const code = location.hash.slice(route.length)
  history.replaceState(null, '', location.pathname)
  try {
    const [, id] = parts(code, reply)
    const channel = mailbox(id)
    channel.onmessage = e => {
      if (e.data !== 'received') return
      channel.close()
      document.body.textContent = uiText("已回传，可关闭本页。")
      window.close()
    }
    channel.postMessage(code)
    document.body.textContent = uiText("正在回传。如未连接，请回到原页面复制回传码。")
    setTimeout(() => channel.close(), 10000)
  } catch { document.body.textContent = uiText("回传码无效，请重新连接。") }
  return true
}

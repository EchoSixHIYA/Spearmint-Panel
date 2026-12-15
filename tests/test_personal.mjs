import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash, pbkdf2Sync } from 'node:crypto'
import { activationCode, challengeRecord, enrollment, inviteLink, loginProof, parseInvite, personalName, remember, savePersonal, unlock } from '../web/src/personal.ts'

const store = new Map()
globalThis.localStorage = { getItem: k => store.get(k) ?? null, setItem: (k,v) => store.set(k,v) }
globalThis.location = { origin: 'https://first.example' }
const realm = 'grv1-' + 'a'.repeat(32)
const name = 'fixture'
const password = 'test personal password'
const link = inviteLink(name, 'x'.repeat(43), realm)
const invite = parseInvite(link)

test('invitation stays in fragment and is limited to HTTPS panels', () => {
  assert.deepEqual(invite, { realm, username: name, code: 'x'.repeat(43), origin: location.origin })
  assert.equal(new URL(link).search, '')
  assert.throws(() => parseInvite(link.replace('https://', 'http://')))
  assert.throws(() => parseInvite(link.replace('https://', 'https://user@')))
})

test('initial activation uses a distinct, Grove-scoped single-use ticket', async () => {
  const code = await activationCode(realm, name, password)
  const salt = JSON.stringify(['spearmint.activation.v1', realm, name])
  assert.equal(code, pbkdf2Sync(password, salt, 600000, 32, 'sha256').toString('base64url'))
  assert.notEqual(code, await activationCode(realm, 'someone', password))
})

test('encrypted browser profile restores identity while separating login keys and challenges', async () => {
  store.clear()
  const account = await unlock(name, password, true)
  await savePersonal(account)
  const first = await enrollment(account, invite)
  const second = await enrollment(account, { ...invite, realm:'grv1-' + 'b'.repeat(32) })
  assert.notEqual(first.device_key, second.device_key)
  assert.equal(first.person.public_key, second.person.public_key)
  const place = { realm, username: name, label:'First', origin:location.origin }
  await remember(account, place)
  const saved = account.previous
  for(const secret of [account.profile.root, password, invite.code, realm]) assert.ok(!saved.includes(secret))
  await assert.rejects(unlock(name, 'different-password'))
  await assert.rejects(unlock(name, password, false, saved))
  store.clear()
  const restored = await unlock(name, password, false, saved)
  assert.equal((await enrollment(restored, invite)).device_key, first.device_key)
  const node = 'spm1-' + 'a'.repeat(64)
  const id = 'usr1-' + createHash('sha256').update(realm+'\0account:'+name).digest('hex').slice(0,32)
  const challenge = {identity:[realm,id,1,0,1],source:node,scopes:['self','signin'],session_until:1000,
    expires_at:301,issued_at:1,seed_executor:null,joining:null}
  const grant = (await loginProof(restored,place,challenge,node)).grant
  assert.ok(grant.signature)
  assert.equal(grant.record, challengeRecord(challenge))
  assert.notEqual(grant.record, challengeRecord({...challenge,source:'other'}))
  await assert.rejects(loginProof(restored,place,{...challenge,source:'other'},node))
  await assert.rejects(loginProof(restored,place,{...challenge,identity:['other',id]},node))
  assert.notEqual((await enrollment(restored,invite,'rotation')).device_key, first.device_key)
  await remember(restored, {...place,origin:'https://another-panel.example'})
  assert.equal(restored.profile.places.length, 1)
  assert.equal(personalName(realm,name), name)
  assert.equal(personalName('grv1-'+'b'.repeat(32),name), null)
})

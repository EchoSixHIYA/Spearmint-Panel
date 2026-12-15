import { test } from 'node:test'
import assert from 'node:assert/strict'
import { sessionScope, isOwnMembership } from '../web/src/membership.ts'

const member = { realm_id: 'grove-a', member_id: 'member-a', person_id: 'person', role: 'node_admin' }
const session = { grove: true, username: '@member-a', display_name: 'admin', membership: member }

test('Grove UI actions match membership and realm even with identical account names', () => {
  const user = { name: 'admin', id: 'member-a' }
  assert.ok(isOwnMembership(session, 'grove-a', { ...user, name: 'renamed' }))
  assert.ok(!isOwnMembership(session, 'grove-b', user))
  assert.ok(!isOwnMembership(session, 'grove-a', { ...user, id: 'member-b' }))
  assert.ok(!isOwnMembership({ username: 'admin' }, 'grove-a', user))
  assert.ok(isOwnMembership({ ...session, membership: undefined }, 'grove-a', user))
})

test('same person can have distinct Grove scopes independent of display name', () => {
  for (const change of [{ realm_id: 'grove-b' }, { member_id: 'member-b' }, { person_id: 'other' }, { role: 'remote_operator' }]) {
    assert.notEqual(sessionScope(session), sessionScope({ ...session, membership: { ...member, ...change } }))
  }
  assert.equal(sessionScope(session), sessionScope({ ...session, display_name: 'new-name' }))
  assert.equal(sessionScope({ username: 'admin' }), 'admin')
})

import assert from 'node:assert/strict'
import test from 'node:test'
import { currentRetirementMembers, matchesRetirementTarget } from '../src/retirement-review.ts'
import messages from '../src/messages.json' with { type: 'json' }
import terms from '../src/terminology.json' with { type: 'json' }

const rows = ['local', 'remote'].map(node => ({ node, selected: node === 'remote', blockers: [] }))
const one = { name: 'Example', target: 'remote', passed: true, rows }
const all = { ...one, target: 'all', rows: rows.map(r => ({ ...r, selected: true })) }

test('retirement and whole cluster dissolution never reuse each other’s checks', () => {
  assert.ok(matchesRetirementTarget(one, 'remote'))
  assert.ok(matchesRetirementTarget(all, 'all'))
  assert.equal(matchesRetirementTarget(one, 'all'), false)
  assert.equal(matchesRetirementTarget(all, 'remote'), false)
  assert.equal(matchesRetirementTarget({ ...one, rows: all.rows }, 'remote'), false)
  assert.equal(matchesRetirementTarget({ ...all, rows: one.rows }, 'all'), false)
  assert.equal(matchesRetirementTarget({ ...one, rows: [] }, 'remote'), false)
  const blocked = { ...one, rows: [rows[0], { ...rows[1], blockers: ['busy'] }] }
  assert.equal(matchesRetirementTarget(blocked, 'remote'), false)
  assert.ok(matchesRetirementTarget({ ...blocked, passed: false }, 'remote'))
})

test('only the reviewed cluster and complete member set may continue', () => {
  const members = new Map([['remote', 'Node'], ['local', 'Node']])
  assert.ok(currentRetirementMembers(all, 'Example', members))
  assert.equal(currentRetirementMembers(all, 'Renamed', members), false)
  assert.equal(currentRetirementMembers({ ...all, rows: [rows[0], rows[0]] }, 'Example', members), false)
  members.set('new', 'Node')
  assert.equal(currentRetirementMembers(all, 'Example', members), false)
  members.delete('remote')
  assert.equal(currentRetirementMembers(all, 'Example', members), false)
})

test('standard retirement wording stays technical across selection, errors and countdown', () => {
  for (const key of ['nav.retirement', '退役单个节点', '解散集群', '将卸载全组面板，互联集群不受影响。',
    '请输入完整的 Grove 名称。', '整个 Grove 即将凋萎', '开始解散集群倒计时']) {
    const [zh, garden, en, botanical] = terms[key] ?? messages[key]
    assert.doesNotMatch(zh + en, /花园|植株|嫁接|凋萎|Grove|wither|uproot|plant/i)
    assert.match(garden + botanical, /花园|植株|单株|凋萎|grove|plant|wither/i)
  }
})

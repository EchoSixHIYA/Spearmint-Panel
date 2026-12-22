import test from 'node:test'
import assert from 'node:assert/strict'
import { matchesChoice, readServiceChoices } from '../../web/src/service-choices.ts'

const rows = Array.from({length: 139}, (_, i) => ({name: 'App ' + i, target: 'Unit' + i + '.service'}))

test('one searchable list spans pages, deduplicates IDs and excludes newly registered services', async () => {
  const cursors = [], seen = []
  await readServiceChoices(async offset => {
    cursors.push(offset)
    const candidates = rows.slice(offset, offset + 64)
    if (offset === 64) candidates[0] = rows[63]
    return {candidates, registered: offset ? [rows[8]] : [], next_offset: offset < 128 ? offset + 64 : null}
  }, page => seen.push(page.candidates), new AbortController().signal)
  assert.deepEqual(cursors, [0,64,128])
  assert.deepEqual(seen.map(items => items.length), [64,126,137])
  assert.deepEqual(seen.at(-1).filter(row => matchesChoice(row,' uNIT138. ')), [rows[138]])
  assert(!seen.at(-1).includes(rows[8]))
  assert(matchesChoice(rows[1], 'app 1'))
  assert(matchesChoice({target: 'abcdef0000987', name:'容器'}, '0000987'))
  assert(matchesChoice({target: 'x', name:'demo', detail:'上海节点'}, '上海'))
})

test('a late reply cannot populate the list after changing node or kind', async () => {
  const controller = new AbortController()
  const seen = []
  await readServiceChoices(async offset => {
    if (offset) controller.abort()
    return {candidates: [rows[offset]], registered: [], next_offset: offset + 1}
  }, page => seen.push(page.candidates), controller.signal)
  assert.deepEqual(seen, [[rows[0]]])
})

test('partial results stay usable after a timeout or a non-advancing cursor', async () => {
  for (const timeout of [true, false]) {
    const seen = []
    await assert.rejects(readServiceChoices(async offset => {
      if (offset && timeout) throw new Error('timeout')
      return {candidates: [rows[offset]], registered: [], next_offset: 1}
    }, page => seen.push(page.candidates), new AbortController().signal))
    assert.deepEqual(seen, [[rows[0]]])
  }
})

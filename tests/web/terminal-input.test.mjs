import test from 'node:test'
import assert from 'node:assert/strict'
import { isPasteKey, inputChunk, pasteText, capturePaste } from '../../web/src/terminal-input.ts'

test('paste shortcuts leave normal keys, interrupts and AltGr alone', () => {
  assert.ok(isPasteKey({key:'v', ctrlKey:true}))
  assert.ok(isPasteKey({key:'V', ctrlKey:true, shiftKey:true}))
  assert.ok(isPasteKey({key:'v', metaKey:true}))
  assert.ok(isPasteKey({key:'Insert', shiftKey:true}))
  assert.ok(!isPasteKey({key:'c', ctrlKey:true}))
  assert.ok(!isPasteKey({key:'v', ctrlKey:true, altKey:true}))
})

test('paste is delivered once, preserving indentation without submitting the final line', () => {
  let handled = 0, stopped = 0
  const input = []
  capturePaste({preventDefault(){handled++}, stopPropagation(){stopped++},
    clipboardData: {getData(type){assert.equal(type, 'text/plain');return '中文\r\n\t  echo "$a"  \r\n'}}},
    value => input.push(pasteText(value)))
  assert.equal(handled, 1)
  assert.equal(stopped, 1)
  assert.deepEqual(input, ['中文\n\t  echo "$a"  '])
  assert.equal(pasteText('pwd\n'), 'pwd')
  assert.equal(pasteText('a\x1b[201~b\r'), 'a[201~b')
})

test('large bracketed input crosses RPCs without breaking UTF-8 or duplicating markers', () => {
  const original = '\x1b[200~' + 'a'.repeat(4089) + '🌱好\ncd 项目\n'.repeat(4000) + '\x1b[201~'
  let pending = original
  const chunks = []
  while (pending) {
    const data = inputChunk(pending)
    assert.ok(data.length && Buffer.byteLength(data) <= 4096)
    chunks.push(Buffer.from(data).toString('utf8'))
    pending = pending.slice(data.length)
  }
  assert.equal(chunks.join(''), original)
})

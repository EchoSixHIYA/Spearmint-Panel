import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { currentLocale, saveLocale, term, uiText } from '../src/i18n.ts'
import { httpsPanelAddress } from '../src/grove-directory.ts'
import concepts from '../src/terminology.json' with { type: 'json' }
import messages from '../src/messages.json' with { type: 'json' }

const modes = ['zh-CN', 'en'].flatMap(language =>
  ['standard', 'botanical'].map(terminology => ({ language, terminology, showStandardTerms: true })))

test('language and terminology are independent across all four modes', () => {
  const probe = key => modes.map(mode => term(key, mode))
  assert.deepEqual(probe('合并集群'), ['合并集群', '合园', 'Merge Clusters', 'Merge Groves'])
  assert.deepEqual(probe('服务'), ['服务', '枝条', 'Service', 'Branch'])
  assert.deepEqual(probe('节点'), ['节点', '植株', 'Node', 'Plant'])
  assert.deepEqual(probe('集群'), ['集群', '花园', 'Cluster', 'Grove'])
  for (const [key, values] of Object.entries(concepts)) {
    assert.deepEqual(probe(key), values)
    assert.equal(term(key, { ...modes[3], showStandardTerms: false }), values[3])
  }
})

test('every message has four complete versions with matching placeholders', () => {
  const slots = s => (s.match(/\{\d+\}/g) || []).sort()
  for (const [key, values] of Object.entries({ ...messages, ...concepts })) {
    assert.equal(values.length, 4, key)
    for (const value of values) {
      assert.ok(value.trim(), key)
      assert.deepEqual(slots(value), slots(key), key)
    }
    assert.doesNotMatch(values.slice(2).join(' '), /[\u4e00-\u9fff]/u, key)
  }
})

test('every literal lookup in the console has a translation', () => {
  const dir = new URL('../src/', import.meta.url)
  const missing = new Set()
  for (const file of readdirSync(dir).filter(name => /\.tsx?$/.test(name))) {
    const text = readFileSync(new URL(file, dir), 'utf8')
    for (const [, literal] of text.matchAll(/\buiText\(("(?:\\.|[^"\\])*")/g)) {
      const key = JSON.parse(literal)
      if (!Object.hasOwn(messages, key) && !Object.hasOwn(concepts, key)) missing.add(key)
    }
  }
  assert.deepEqual([...missing], [])
})

test('preferences persist and placeholders preserve user text verbatim', () => {
  const saved = new Map()
  const initial = Object.getOwnPropertyDescriptor(globalThis, 'localStorage')
  Object.defineProperty(globalThis, 'localStorage', { configurable: true,
    value: { setItem: (k,v) => saved.set(k,v), getItem: k => saved.get(k) } })
  try {
    const name = '香港节点 $& {0} Cluster / Branch'
    for (const mode of modes) {
      saveLocale(mode)
      assert.deepEqual(currentLocale(), mode)
      assert.deepEqual(JSON.parse(saved.get('spearmint-locale')), mode)
      assert.ok(uiText('登记地址 · {0}', name).endsWith(name))
      assert.equal(uiText('constructor'), 'constructor')
    }
    assert.match(uiText('开始解散集群倒计时'), /wither/i)
    assert.equal(uiText('管理员'), 'Gardener (Administrator)')
  } finally {
    saveLocale(modes[0])
    if (initial) Object.defineProperty(globalThis, 'localStorage', initial)
    else delete globalThis.localStorage
  }
})

test('show explicit HTTPS ports without inferring a panel from Mesh', () => {
  assert.equal(httpsPanelAddress('https://example.test'), 'https://example.test:443')
  assert.equal(httpsPanelAddress('https://127.0.0.1:18443'), 'https://127.0.0.1:18443')
  assert.equal(httpsPanelAddress('https://[::1]:8765'), 'https://[::1]:8765')
  for (const v of [undefined, 'server:8766', 'http://host', 'https://user@host', 'https://host/path', 'https://host:0']) {
    assert.equal(httpsPanelAddress(v), undefined)
  }
})

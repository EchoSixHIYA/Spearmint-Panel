import assert from 'node:assert/strict'
import { test } from 'node:test'
import { graphLayers, segmentBlocked } from '../web/src/network-geometry.ts'
import { ringLayout, ringWires } from '../web/src/network-rings.ts'

function checkNoCrossings(wires) {
  const side = (a, b, p) => (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)
  const segments = []
  for (const [id, points] of wires) {
    for (let i = 1; i < points.length; i++) {
      const a = points[i - 1], b = points[i]
      for (const [key, c, d] of segments) {
        if (key === id) continue
        assert.ok(side(a, b, c) * side(a, b, d) > 0 || side(c, d, a) * side(c, d, b) > 0
          || Math.max(a.x, b.x) < Math.min(c.x, d.x) || Math.max(c.x, d.x) < Math.min(a.x, b.x)
          || Math.max(a.y, b.y) < Math.min(c.y, d.y) || Math.max(c.y, d.y) < Math.min(a.y, b.y),
        id + ' touches or crosses ' + key)
      }
      segments.push([id, a, b])
    }
  }
}

function check(parents, extra = [], portrait = false) {
  const links = parents.flatMap((p, i) => p == null ? [] : [{ from: String(p), to: String(i + 1) }]).concat(extra)
  const nodes = Array.from({ length: parents.length + 1 }, (_, i) => String(i))
  const depths = graphLayers('0', nodes, links, new Map())
  const layout = ringLayout('0', depths, links, portrait)
  const { cards, width, height } = layout
  const byId = new Map(cards.map(c => [c.id, c]))
  assert.equal(byId.size, nodes.length)
  assert.equal(byId.get('0').x, width / 2)
  assert.equal(byId.get('0').y, height / 2)
  for (const a of cards) {
    assert.ok(a.left > 0 && a.top > 0 && a.right < width && a.bottom < height)
    for (const b of cards) if (a !== b) {
      assert.ok(Math.abs(a.x - b.x) >= a.width + 23 || Math.abs(a.y - b.y) >= a.height + 23)
    }
  }
  const wires = ringWires(layout, links)
  assert.equal(wires.size, links.length)
  for (const { from, to } of links) {
    const points = wires.get(from + '/' + to)
    for (const [id, p] of [[from, points[0]], [to, points.at(-1)]]) {
      const c = byId.get(id)
      const radius = c.height / 2
      const edge = Math.hypot(Math.max(0, Math.abs(c.x - p.x) - (c.width / 2 - radius)), c.y - p.y)
      assert.ok(Math.abs(edge - radius) < 1e-6)
    }
    for (let i = 1; i < points.length; i++) {
      for (const c of cards) if (c.id !== from && c.id !== to) {
        assert.ok(!segmentBlocked(points[i - 1], points[i], c), from + ' to ' + to + ' crosses ' + c.id)
      }
    }
  }
  const reversed = graphLayers('0', nodes.reverse(), [...links].reverse(), new Map())
  assert.deepEqual(ringLayout('0', reversed, [...links].reverse(), portrait), layout)
  return layout
}

test('current node stays centered and probes do not invent edges', () => {
  check([])
  const map = check([0, 0, 0, 0, 0, null, 0, 0, 0, 1, 1, 9])
  assert.equal(map.rings.length, 2)
  for (const { id, x, y } of map.cards.slice(1)) {
    const ring = map.rings[Number(id) < 10 ? 0 : 1]
    assert.ok(Math.abs(Math.hypot((x - map.cx) / ring.rx, (y - map.cy) / ring.ry) - 1) < .001)
  }
})

test('portrait rings use the vertical space while keeping the local node centered', () => {
  const map = check([0, 0, 0, 0, 0, null, 0, 0, 0, 1, 1, 9], [], true)
  assert.ok(map.height > map.width)
})

test('large star networks preserve every connection around intervening cards', () => {
  for (const count of [1, 2, 3, 5, 8, 10, 12, 16, 34, 128, 200]) check(Array(count).fill(0))
})

test('multiple hops and same-ring cross-links avoid every other card', () => {
  check(Array.from({ length: 65 }, (_, i) => Math.floor(i / 4)), [{ from: '1', to: '3' }, { from: '6', to: '14' }])
})

test('outer branches keep their parent order on both wide and tall rings', () => {
  const parents = [0, 1, 2, 3, 1, 5, 5, 2, 6, 7, 6, 4]
  const links = parents.map((p, i) => ({ from: String(p), to: String(i + 1) }))
  for (const portrait of [false, true]) {
    const layout = check(parents, [], portrait)
    const wires = ringWires(layout, links)
    checkNoCrossings(wires)
    const reversed = ringWires(layout, links.toReversed().map(({ from, to }) => ({ from: to, to: from })))
    for (const { from, to } of links) {
      assert.deepEqual(reversed.get(to + '/' + from), wires.get(from + '/' + to).toReversed())
    }
  }
})

test('the Beijing detour clears the Hong Kong branch as cards shift relative to the routing grid', () => {
  // Measured at 112% zoom. The company server blocks the lower corridor.
  const centers = { sh: [662, 294], bj: [208, 176], hk: [469, 157], nas: [995, 241],
    desktop: [729, 176], us: [810, 59], gateway: [572, 410], server: [389, 282] }
  const links = [['sh', 'bj'], ['sh', 'hk'], ['sh', 'desktop'], ['desktop', 'us'], ['sh', 'nas'],
    ['gateway', 'sh'], ['gateway', 'server']].map(([from, to]) => ({ from, to }))
  for (let dx = 0; dx < 16; dx++) for (let dy = 0; dy < 16; dy++) {
    const cards = Object.entries(centers).map(([id, [cx, cy]]) => {
      const x = (cx + dx) / 1.12, y = (cy + dy) / 1.12
      return { id, x, y, left: x - 84, right: x + 84, top: y - 26, bottom: y + 26, width: 168, height: 52 }
    })
    const wires = ringWires({ cards, width: 1050, height: 500 }, links)
    assert.equal(wires.size, links.length)
    checkNoCrossings(wires)
    const line = wires.get('sh/bj')
    assert.ok(line.length <= 3)
    for (const c of cards) if (!['sh', 'bj'].includes(c.id)) {
      for (let i = 1; i < line.length; i++) assert.ok(!segmentBlocked(line[i - 1], line[i], c))
    }
  }
})

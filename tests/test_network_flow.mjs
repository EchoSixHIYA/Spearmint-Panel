import assert from 'node:assert/strict'
import { test } from 'node:test'
import { flowMarks, graftPaint, phases, wireFlow } from '../web/src/network-flow.ts'
import { linkGeometry } from '../web/src/network-geometry.ts'

const node = (id, peer = {}) => ({ id, local: id === 'a', status: 'online', observations: [],
  peer: id === 'a' ? undefined : { status: 'online', node_id: id, ...peer } })
const a = node('a')
const report = (id, direction) => ({ method: 'direct', observer_node_id: id, remaining_seconds: 5, dial_direction: direction })

test('dial direction is independent of draw order and the business route', () => {
  const b = node('b', { initiator_node_id: 'b', direct: true })
  assert.equal(wireFlow(a, b), 'reverse')
  assert.equal(wireFlow(b, a), 'forward')
  b.peer.initiator_node_id = 'a'
  assert.equal(wireFlow(a, b), 'forward')
  b.peer.dial_direction = 'both'
  assert.equal(wireFlow(b, a), 'both')
  assert.equal(wireFlow(a, { ...b, status: 'unknown' }), undefined)
  assert.equal(wireFlow(a, node('c', { initiator_node_id: 'b' })), undefined)
  assert.equal(wireFlow(a, node('c', { graft: {}, dial_direction: 'inbound' })), undefined)
  assert.equal(wireFlow(a, node('b', { direct: true })), undefined)
})

test('only fresh per-hop neighbor evidence can decorate a remote segment', () => {
  const b = node('b', { initiator_node_id: 'a' }), c = node('c', { initiator_node_id: 'c' })
  assert.equal(wireFlow(b, c), undefined)
  c.observations = [report('other', 'both'), report('b', 'inbound')]
  assert.equal(wireFlow(b, c), 'reverse')
  assert.equal(wireFlow(c, b), 'forward')
  b.observations = [report('c', 'inbound')]
  assert.equal(wireFlow(b, c), undefined)
  c.observations[1].remaining_seconds = 0
  assert.equal(wireFlow(b, c), 'forward')
  b.observations[0].dial_direction = 'both'
  assert.equal(wireFlow(c, b), 'both')
  b.observations[0].method = 'local'
  assert.equal(wireFlow(b, c), undefined)
})

const horizontal = x => [{ x: 0, y: 0 }, { x, y: 0 }]
const coords = d => [...d.matchAll(/[ML](-?[\d.]+) (-?[\d.]+)/g)].map(m => [+m[1], +m[2]])

test('graft directions follow the reported hop through gateways, relays and multiple realms', () => {
  const b = node('b', { graft: { hue: 208, dial_from: { a: 'inbound' } } })
  const c = node('c', { graft: { hue: 208, dial_from: { b: 'outbound' } } })
  const d = node('d', { graft: { hue: 0, dial_from: { c: 'both' } } })
  assert.equal(wireFlow(a, b), 'reverse')
  assert.equal(wireFlow(b, a), 'forward')
  assert.equal(wireFlow(b, c), 'forward')
  assert.equal(wireFlow(c, b), 'reverse')
  assert.equal(wireFlow(c, d), 'both')
  assert.equal(wireFlow(a, c), undefined)
  assert.equal(wireFlow(node('e'), d), undefined)
  assert.equal(wireFlow(c, { ...d, status: 'unreachable' }), undefined)
  b.peer.graft.dial_from = { e: 'outbound' }
  assert.equal(wireFlow(a, b), undefined)
  assert.equal(wireFlow(node('e'), b), 'forward')
})

test('graft wires use each realm colour, preserving both ends across multiple grafts', () => {
  const blue = node('b', { graft: { hue: 208 } }), red = node('c', { graft: { hue: 0 } })
  assert.equal(graftPaint(a, node('d'), horizontal(100)), undefined)
  assert.deepEqual(graftPaint(blue, node('e', { graft: { hue: 208 } }), horizontal(100)),
    { start: 'hsl(208 82% 76%)', end: 'hsl(208 82% 76%)' })
  const bridge = graftPaint(a, blue, horizontal(100))
  assert.equal(bridge.start, '#98dead')
  assert.equal(bridge.end, 'hsl(208 82% 76%)')
  assert.deepEqual(bridge.gradient, { x1: 30, y1: 0, x2: 70, y2: 0 })
  const layers = graftPaint(blue, red, [{ x: 0, y: 90 }, { x: 0, y: -10 }])
  assert.equal(layers.start, bridge.end)
  assert.equal(layers.end, 'hsl(0 82% 76%)')
  assert.deepEqual(layers.gradient, { x1: 0, y1: 60, x2: 0, y2: 20 })
})

test('gradient anchors follow routed distance and reverse with endpoint order', () => {
  const line = [{ x: 0, y: 0 }, { x: 0, y: 20 }, { x: 0, y: 20 }, { x: 80, y: 20 }]
  const b = node('b', { graft: { hue: 295 } })
  assert.deepEqual(graftPaint(a, b, line).gradient, { x1: 10, y1: 20, x2: 50, y2: 20 })
  assert.deepEqual(graftPaint(b, a, line.reverse()).gradient, { x1: 50, y1: 20, x2: 10, y2: 20 })
  assert.equal(graftPaint(b, a, horizontal(0)).gradient, undefined)
})

test('repeated chevrons and the two counter-moving halves of each fold follow the wire', () => {
  const straight = horizontal(50)
  const forward = flowMarks(straight, 'forward'), reverse = flowMarks(straight, 'reverse')
  assert.equal(forward.length, 4)
  assert.deepEqual(coords(forward[0]), [[7.75,-3.5],[12.25,0],[7.75,3.5]])
  assert.deepEqual(coords(reverse[0]), [[42.25,-3.5],[37.75,0],[42.25,3.5]])
  const both = flowMarks(straight, 'both')
  assert.deepEqual(coords(both[0]), [[9.4,-5],[12.6,-1.2],[10,0],[40,0],[37.4,1.2],[40.6,5]])
  const turns = flowMarks([...straight, { x: 50, y: -50 }], 'forward')
  assert.ok(coords(turns.at(-1))[1][1] < coords(turns.at(-1))[0][1])
})

test('curve samples retain the real endpoints and the number of animated paths is bounded', () => {
  const box = (left, top) => ({ left, top, width: 100, height: 50, right: left + 100, bottom: top + 50 })
  const wire = linkGeometry(box(20, 10), box(230, 170), box(10, 10), false, false, [], 0)
  assert.match(wire.path, / C /)
  assert.deepEqual(wire.points[0], { x: wire.x1, y: wire.y1 })
  assert.deepEqual(wire.points.at(-1), { x: wire.x2, y: wire.y2 })
  assert.ok(wire.points.length > 2)
  assert.ok(!/NaN|Infinity/.test(flowMarks(wire.points, 'forward').join('')))
  assert.deepEqual(flowMarks(horizontal(15), 'forward'), [])
  assert.deepEqual(flowMarks(horizontal(0), 'both'), [])
  assert.equal(flowMarks(horizontal(30000), 'both').length, phases)
})

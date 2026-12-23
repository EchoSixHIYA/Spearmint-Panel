import { segmentBlocked } from './network-geometry.ts'

type Point = { x: number; y: number }
type Link = { from: string; to: string }
const turn = Math.PI * 2
const cardWidth = 168, cardHeight = 52
const dx = cardWidth + 44, dy = cardHeight + 32

// Use card-sized units so the angular spacing also clears wide horizontal labels.
function innerRing(count: number) {
  let best = { rx: Infinity, ry: Infinity, phase: 0 }
  for (let rotation = 0; rotation < 24; rotation++) {
    const phase = turn * rotation / (24 * count)
    let rx = 298, ry = 145
    for (let i = 0; i < count; i++) {
      const a = phase + turn * i / count, b = phase + turn * (i + 1) / count
      for (const [x, y] of [[Math.cos(a), Math.sin(a)], [Math.cos(a) - Math.cos(b), Math.sin(a) - Math.sin(b)]]) {
        if (Math.abs(x) + Math.abs(y) < .001) continue
        if (Math.abs(x) * 2 / dx > Math.abs(y) / dy) rx = Math.max(rx, dx / Math.abs(x))
        else ry = Math.max(ry, dy / Math.abs(y))
      }
    }
    if (Math.max(rx, ry * 2) < Math.max(best.rx, best.ry * 2)) best = { rx, ry, phase }
  }
  return best
}

function box(id: string, x: number, y: number, height: number) {
  return { id, x, y, left: x - cardWidth / 2, top: y - height / 2, right: x + cardWidth / 2, bottom: y + height / 2,
    width: cardWidth, height }
}
type Card = ReturnType<typeof box>

// Greedy placement can strand the last child on the far side of another
// branch. Match the occupied slots to the cyclic order of the parents,
// choosing the rotation with the smallest total angular displacement.
function orderBranches(slots: { id: string; angle: number }[], bearing: (id: string) => number) {
  if (slots.length < 2 || bearing(slots[0].id) === bearing(slots.at(-1)!.id)) return
  const ids = slots.map(s => s.id)
  slots.sort((a, b) => a.angle - b.angle)
  let best = Infinity, offset = 0
  for (let start = 0; start < slots.length; start++) {
    let score = 0
    for (let i = 0; i < slots.length; i++) {
      const delta = Math.abs(slots[(start + i) % slots.length].angle - bearing(ids[i]))
      score += Math.min(delta, turn - delta) ** 2
    }
    if (score < best) { best = score; offset = start }
  }
  ids.forEach((id, i) => { slots[(offset + i) % slots.length].id = id })
}

export function ringLayout(current: string, depths: ReadonlyMap<string, number>, links: readonly Link[], portrait = false) {
  const parents = new Map<string, string>()
  for (const { from, to } of links) {
    const [a, b] = depths.get(from)! < depths.get(to)! ? [from, to] : [to, from]
    if (depths.get(a)! < depths.get(b)! && (!parents.has(b) || parents.get(b)! > a)) parents.set(b, a)
  }
  const children = new Map<string, number>()
  for (const parent of parents.values()) children.set(parent, (children.get(parent) ?? 0) + 1)
  const layers = new Map<number, string[]>()
  for (const [id, depth] of depths) {
    if (!depth) continue
    if (!layers.has(depth)) layers.set(depth, [])
    layers.get(depth)!.push(id)
  }
  const placed = [{ id: current, x: 0, y: 0 }]
  const rings: { rx: number; ry: number }[] = []
  const angles = new Map<string, number>()
  const inner = innerRing(Math.min(layers.get(1)?.length ?? 0, 12))
  for (const depth of [...layers.keys()].sort((a, b) => a - b)) {
    const members = layers.get(depth)!
    const bearing = (id: string) => angles.get(parents.get(id) ?? '') ?? 0
    members.sort((a, b) => bearing(a) - bearing(b) || (children.get(b) ?? 0) - (children.get(a) ?? 0) || a.localeCompare(b))
    const hubs = members.filter(id => children.has(id)).length
    let offset = 0
    while (offset < members.length) {
      const first = !rings.length
      const rx = inner.rx + rings.length * (dx + 24)
      const ry = inner.ry + rings.length * (dy + 25)
      const capacity = first ? Math.min(members.length, 12) : Math.floor(5 * rx / dx)
      rings.push({ rx, ry })
      const count = first ? capacity : capacity * 8
      const slots = Array.from({ length: count }, (_, i) => (first ? inner.phase : 0) + i * turn / count)
      const candidates = slots.map(angle => ({ angle, x: Math.cos(angle) * rx, y: Math.sin(angle) * ry }))
      const apart = (a: Point, b: Point) => Math.abs(a.x - b.x) >= dx - .01 || Math.abs(a.y - b.y) >= dy - .01
      let free = candidates.filter(p => placed.every(q => apart(p, q)))
      const batch = members.slice(offset, offset + capacity)
      const occupied = []
      for (const [i, id] of batch.entries()) {
        if (!free.length) break
        // Spread hubs across opposing quadrants, leaving room for their children.
        const desired = angles.get(parents.get(id) ?? '') ?? (first && children.has(id)
          ? i * turn / hubs - Math.PI / 4 : i * turn / batch.length)
        const closest = free.reduce((best, p) =>
          Math.cos(p.angle - desired) > Math.cos(best.angle - desired) ? p : best)
        occupied.push({ id, ...closest })
        free = free.filter(p => apart(p, closest))
        offset++
      }
      orderBranches(occupied, bearing)
      for (const { id, angle, x, y } of occupied) {
        angles.set(id, angle)
        placed.push({ id, x, y })
      }
    }
  }
  const cx = Math.ceil(Math.max(...placed.map(p => Math.abs(p.x))) + cardWidth / 2 + 16)
  // Use the same angular order when rotating a phone, with taller cards and orbits.
  const stretch = portrait ? 3 : 1
  const cy = Math.ceil((Math.max(...placed.map(p => Math.abs(p.y))) + cardHeight / 2) * stretch + 16)
  for (const ring of rings) ring.ry *= stretch
  const cards = placed.map(p => box(p.id, cx + p.x, cy + p.y * stretch, cardHeight * stretch))
  return { cards, rings, cx, cy, width: 2 * cx, height: 2 * cy }
}

function port(card: Card, toward: Point) {
  const x = toward.x - card.x, y = toward.y - card.y
  // Intersect the ray with the flat edge or the circular end of the capsule.
  const r = card.height / 2, half = card.width / 2 - r
  const length = x * x + y * y
  const t = Math.abs(x) * r <= half * Math.abs(y) ? r / Math.abs(y)
    : (Math.abs(x) * half + Math.sqrt(r * r * length - half * half * y * y)) / length
  return { x: card.x + t * x, y: card.y + t * y }
}

// Test the visible strokes, not the rays to the card centers. Even parallel
// strokes need room for the arrowheads on either side of their centerline.
const clearance = 10
const bendPenalty = 6, crowdingPenalty = 100

function near(p: Point, a: Point, b: Point) {
  const x = b.x - a.x, y = b.y - a.y
  const t = Math.max(0, Math.min(1, ((p.x - a.x) * x + (p.y - a.y) * y) / (x * x + y * y || 1)))
  return (p.x - a.x - t * x) ** 2 + (p.y - a.y - t * y) ** 2 < clearance ** 2
}

function side(a: Point, b: Point, p: Point) {
  return (b.x - a.x) * (p.y - a.y) - (b.y - a.y) * (p.x - a.x)
}

function conflict(a: Point, b: Point, c: Point, d: Point) {
  if (Math.max(a.x, b.x) + clearance < Math.min(c.x, d.x) || Math.max(c.x, d.x) + clearance < Math.min(a.x, b.x)
    || Math.max(a.y, b.y) + clearance < Math.min(c.y, d.y) || Math.max(c.y, d.y) + clearance < Math.min(a.y, b.y)) return 0
  if (side(a, b, c) * side(a, b, d) < 0 && side(c, d, a) * side(c, d, b) < 0) return 2
  return near(a, c, d) || near(b, c, d) || near(c, a, b) || near(d, a, b) ? 1 : 0
}

const length = (a: Point, b: Point) => Math.hypot(b.x - a.x, b.y - a.y)

export function ringWires(layout: ReturnType<typeof ringLayout>, links: readonly Link[]) {
  const { cards, width, height } = layout
  const byId = new Map(cards.map((c, i) => [c.id, i]))
  const step = 8, cols = Math.floor(width / step), rows = Math.floor(height / step)
  const point = (i: number) => ({ x: i % cols * step + step / 2, y: Math.floor(i / cols) * step + step / 2 })
  const index = (p: Point) => Math.floor(p.y / step) * cols + Math.floor(p.x / step)
  let blocked: Int32Array | undefined
  function grid() {
    const cells = new Int32Array(cols * rows).fill(-1)
    const low = (v: number) => Math.ceil((v - 7.5) / step - .5)
    const high = (v: number) => Math.floor((v + 7.5) / step - .5)
    cards.forEach((card, i) => {
      for (let y = low(card.top); y <= high(card.bottom); y++) {
        cells.fill(i, y * cols + low(card.left), y * cols + high(card.right) + 1)
      }
    })
    return cells
  }
  // A single flood from a hub serves all its outgoing edges. Stop at the first
  // free cell next to a destination, never traverse another card.
  function search(start: number, cells: Int32Array) {
    const prev = new Int32Array(cells.length).fill(-1), queue = new Int32Array(cells.length)
    const reached = new Int32Array(cards.length).fill(-1)
    const source = index(cards[start])
    prev[source] = source
    queue[0] = source
    let count = 1, head = 0
    function trace(end: number) {
      while (head < count && reached[end] === -1) {
        const k = queue[head++]
        for (const next of [k - cols, k + cols, k - 1, k + 1]) {
          if (prev[next] !== -1 || Math.abs(next % cols - k % cols) > 1) continue
          const obstacle = cells[next]
          if (obstacle !== -1 && obstacle !== start) {
            if (reached[obstacle] === -1) reached[obstacle] = k
            continue
          }
          prev[next] = k
          queue[count++] = next
        }
      }
      if (reached[end] === -1) return []
      const reverse: Point[] = [cards[end]]
      for (let i = reached[end]; i !== source; i = prev[i]) reverse.push(point(i))
      return reverse
    }
    return { start, trace }
  }
  let corridor: ReturnType<typeof search> | undefined
  function route(start: number, end: number) {
    const a = cards[start], b = cards[end]
    const clear = (p: Point, q: Point) => cards.every(c => c === a || c === b || !segmentBlocked(p, q, c))
    if (clear(a, b)) return [a, b]
    if (corridor?.start !== start) corridor = search(start, blocked ??= grid())
    const reverse = corridor.trace(end)
    if (!reverse.length) return []
    const path: Point[] = [a]
    let i = reverse.length - 1
    while (i >= 0) {
      let j = i
      while (j > 0 && clear(path.at(-1)!, reverse[j - 1])) j--
      path.push(reverse[j])
      i = j - 1
    }
    return path
  }
  // Group grid searches by hub. Geometry must not depend on the order or
  // direction in which peers reported the same links.
  const jobs = links.flatMap(({ from, to }) => {
    const i = byId.get(from), j = byId.get(to)
    if (i == null || j == null || i === j) return []
    return [{ start: Math.min(i, j), end: Math.max(i, j), key: from + '/' + to, reverse: i > j }]
  }).sort((a, b) => a.start - b.start || a.end - b.end)
  const paths = jobs.map(job => ({ ...job, path: route(job.start, job.end),
    span: length(cards[job.start], cards[job.end]) }))
  // Reserve short direct branches first. Longer branches can then fan out
  // around them instead of following the same shortest grid corridor.
  paths.sort((a, b) => Number(a.path.length > 2) - Number(b.path.length > 2) || a.span - b.span)
  const wires = new Map<string, Point[]>()
  const segments: [Point, Point][] = []
  for (const { start, end, key, reverse, path, span } of paths) {
    if (!path.length) continue
    const a = cards[start], b = cards[end]
    let best: Point[] = [], cost = Infinity
    function consider(line: Point[]) {
      let score = (line.length - 2) * bendPenalty
      for (let i = 1; i < line.length; i++) score += length(line[i - 1], line[i])
      if (score >= cost) return
      line[0] = port(a, line[1])
      line[line.length - 1] = port(b, line.at(-2)!)
      for (let i = 1; i < line.length; i++) {
        for (const [c, d] of segments) {
          score += crowdingPenalty * conflict(line[i - 1], line[i], c, d)
          if (score >= cost) return
        }
      }
      best = line
      cost = score
    }
    consider(path)
    if (cost > span) {
      // Sample both sides of the chord. Keep the grid route as a fallback
      // through dense groups where a single bend cannot clear all cards.
      const x = b.x - a.x, y = b.y - a.y
      function bend(p: Point) {
        if (p.x < 8 || p.y < 8 || p.x > width - 8 || p.y > height - 8) return
        if (length(a, p) + length(p, b) + bendPenalty >= cost) return
        if ((a.x - p.x) * (b.x - p.x) + (a.y - p.y) * (b.y - p.y) > 0) return
        if (cards.some(c => (c !== a && segmentBlocked(a, p, c)) || (c !== b && segmentBlocked(p, b, c)))) return
        consider([a, p, b])
      }
      for (const offset of [12, -12, 24, -24, 48, -48, 96, -96, 144, -144]) {
        for (const t of [.5, .25, .75]) {
          bend({ x: a.x + x * t - y * offset / span, y: a.y + y * t + x * offset / span })
        }
      }
      if (cost >= span + crowdingPenalty) {
        for (const c of cards) if (c !== a && c !== b && segmentBlocked(a, b, c)) {
          for (const x of [c.left - 12, c.right + 12]) for (const y of [c.top - 12, c.bottom + 12]) bend({ x, y })
        }
      }
    }
    for (let i = 1; i < best.length; i++) segments.push([best[i - 1], best[i]])
    wires.set(key, reverse ? best.reverse() : best)
  }
  return wires
}

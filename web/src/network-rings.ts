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
      for (const [i, id] of batch.entries()) {
        if (!free.length) break
        // Spread hubs across opposing quadrants, leaving room for their children.
        const desired = angles.get(parents.get(id) ?? '') ?? (first && children.has(id)
          ? i * turn / hubs - Math.PI / 4 : i * turn / batch.length)
        const closest = free.reduce((best, p) =>
          Math.cos(p.angle - desired) > Math.cos(best.angle - desired) ? p : best)
        angles.set(id, closest.angle)
        placed.push({ id, x: closest.x, y: closest.y })
        free = free.filter(p => apart(p, closest))
        offset++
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

// Most branches have direct sight of their parent. For a cross-link or an overflow
// ring, find a free corridor on a shared grid, then remove unnecessary bends.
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
  return new Map(links.flatMap(({ from, to }) => {
    const start = byId.get(from), end = byId.get(to)
    if (start == null || end == null || start === end) return []
    const line = route(start, end)
    if (!line.length) return []
    line[0] = port(cards[start], line[1])
    line[line.length - 1] = port(cards[end], line.at(-2)!)
    return [[from + '/' + to, line] as const]
  }))
}

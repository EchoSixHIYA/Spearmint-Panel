import type { DialDirection, NodeView } from './console-data'

type Point = { x: number; y: number }
type Flow = 'forward' | 'reverse' | 'both'

// Match the Grove legend, including hue 0 at the seam of the colour wheel.
function groveColor(node?: NodeView) {
  const graft = node?.peer?.graft
  return graft ? 'hsl(' + (graft.hue ?? 208) + ' 82% 76%)' : '#98dead'
}

// A gradient in graph coordinates also works for perfectly horizontal and
// vertical links. Its ends follow the actual route through bends and curves.
export function graftPaint(from: NodeView | undefined, to: NodeView | undefined, points: readonly Point[]) {
  if (!from?.peer?.graft && !to?.peer?.graft) return
  const start = groveColor(from), end = groveColor(to)
  if (start === end || points.length < 2) return { start, end }
  const distance = [0]
  for (let i = 1; i < points.length; i++) {
    distance.push(distance[i - 1] + Math.hypot(points[i].x - points[i - 1].x, points[i].y - points[i - 1].y))
  }
  const total = distance.at(-1)!
  if (!total) return { start, end }
  function at(fraction: number) {
    const offset = total * fraction
    const i = distance.findIndex(d => d >= offset)
    const a = points[i - 1], b = points[i]
    const t = (offset - distance[i - 1]) / (distance[i] - distance[i - 1])
    return { x: a.x + t * (b.x - a.x), y: a.y + t * (b.y - a.y) }
  }
  const a = at(.3), b = at(.7)
  return { start, end, gradient: { x1: a.x, y1: a.y, x2: b.x, y2: b.y } }
}

// The route is ordered from the panel outwards. Dial evidence is relative to
// the reporting endpoint and can point the other way along any individual hop.
function reportedBy(observer: NodeView, target: NodeView): DialDirection | undefined {
  // Only use evidence for this exact graft hop, never the direction of
  // the panel's RPC or a separate local Mesh connection to the same node.
  if (observer.peer?.graft || target.peer?.graft) return target.peer?.graft?.dial_from?.[observer.id]
  if (observer.local) {
    const peer = target.peer
    if (!peer || peer.status !== 'online') return
    if (peer.dial_direction) return peer.dial_direction
    // Older panels only report the initiator of the surviving transport.
    if (peer.initiator_node_id === observer.id) return 'outbound'
    if (peer.initiator_node_id === target.id) return 'inbound'
    return
  }
  return target.observations.find(o => o.observer_node_id === observer.id
    && o.method === 'direct' && o.remaining_seconds > 0)?.dial_direction
}

export function wireFlow(from?: NodeView, to?: NodeView): Flow | undefined {
  if (!from || !to || from.status !== 'online' || to.status !== 'online'
    || from.id === to.id) return
  const a = reportedBy(from, to), b = reportedBy(to, from)
  if (a === 'both' || b === 'both') return 'both'
  const forward = a === 'outbound' || b === 'inbound'
  const reverse = a === 'inbound' || b === 'outbound'
  // Two possibly out-of-step observers cannot prove a simultaneous dial.
  if (forward !== reverse) return forward ? 'forward' : 'reverse'
}

export const phases = 12

/** Space the marks by arc length on the same polyline used for obstacle checks.
 * Group marks by animation phase so even long wires need at most 12 SVG paths. */
export function flowMarks(points: readonly Point[], flow: Flow): string[] {
  const segments = []
  let total = 0
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1], b = points[i]
    const dx = b.x - a.x, dy = b.y - a.y, length = Math.hypot(dx, dy)
    if (!length) continue
    segments.push({ a, ux: dx / length, uy: dy / length, start: total, end: total + length })
    total += length
  }
  // Leave room for the two round ports. Short wires use the plain stroke.
  if (!Number.isFinite(total) || total < 20) return []
  const count = Math.min(512, Math.max(1, Math.round((total - 10) / 10)))
  const paths: string[] = []
  function add(index: number, mark: string) {
    const phase = index % phases
    paths[phase] = (paths[phase] ?? '') + mark
  }
  let segment = 0
  for (let i = 0; i < count; i++) {
    const at = 5 + (i + .5) * (total - 10) / count
    while (segments[segment].end < at) segment++
    const { a, ux, uy, start } = segments[segment]
    const x = a.x + (at - start) * ux, y = a.y + (at - start) * uy
    const point = (along: number, across: number) =>
      (x + along * ux - across * uy).toFixed(2) + ' ' + (y + along * uy + across * ux).toFixed(2)
    if (flow === 'both') {
      // A continuous folded mark, with its two halves lighting in opposite directions.
      const middle = point(0, 0)
      add(i, 'M' + point(-.6, -5) + 'L' + point(2.6, -1.2) + 'L' + middle)
      add(count - 1 - i, 'M' + middle + 'L' + point(-2.6, 1.2) + 'L' + point(.6, 5))
    } else {
      const tip = flow === 'forward' ? 2.25 : -2.25
      add(flow === 'forward' ? i : count - 1 - i,
        'M' + point(-tip, -3.5) + 'L' + point(tip, 0) + 'L' + point(-tip, 3.5))
    }
  }
  return paths
}

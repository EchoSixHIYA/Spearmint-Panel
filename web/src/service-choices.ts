export type Candidate = { target: string; name: string }
export type Registered = Candidate & { id: string; managed: boolean; version: number; command?: string }
export type Candidates = { candidates: Candidate[]; registered: Registered[]; truncated: boolean; next_offset?: number | null }

// Keep RPCs small, but expose one list as pages arrive. A service can move
// between pages while the target is running, so key by host identity, not name.
export async function readServiceChoices(read: (offset: number) => Promise<Candidates>,
  publish: (choices: Candidates) => void, signal: AbortSignal) {
  const services = new Map<string, Candidate>()
  let offset = 0
  while (!signal.aborted) {
    const page = await read(offset)
    if (signal.aborted) return
    for (const item of page.candidates) services.set(item.target, item)
    for (const item of page.registered) services.delete(item.target)
    const next = page.next_offset
    if (next != null && (!Number.isSafeInteger(next) || next <= offset || next > 100_000 || !page.candidates.length)) {
      throw new Error('Invalid service discovery cursor')
    }
    publish({ ...page, candidates: Array.from(services.values()) })
    if (next == null) return
    offset = next
  }
}

export function matchesChoice(item: Candidate & { detail?: string }, query: string) {
  const term = query.trim().toLowerCase()
  return !term || item.name.toLowerCase().includes(term) || item.target.toLowerCase().includes(term)
    || !!item.detail?.toLowerCase().includes(term)
}

export type RetirementReview = {
  name: string
  target: string
  review: string
  passed: boolean
  rows: {
    node: string
    voting: boolean
    selected: boolean
    services: number | null
    blockers: string[]
    handoffs: { id: string; name: string }[]
  }[]
}

// A successful check belongs to exactly one of the two actions on this page.
export function matchesRetirementTarget(plan: RetirementReview, target: string) {
  return plan.target === target && plan.rows.some(row => row.selected) &&
    plan.rows.every(row => row.selected === (target === 'all' || row.node === target) &&
      (!plan.passed || !row.blockers.length))
}

export function currentRetirementMembers(plan: RetirementReview, name: string | undefined, members: ReadonlyMap<string, string>) {
  return plan.name === name && members.size === plan.rows.length &&
    members.size === new Set(plan.rows.map(row => row.node)).size && plan.rows.every(row => members.has(row.node))
}

import type { Session } from './api'

export type Membership = {
  person_id: string
  realm_id: string
  realm_name: string
  member_id: string
  role: 'node_admin' | 'remote_operator'
}

// A person's roles, jobs and cached topology belong to a particular Grove.
export function sessionScope(session: Session) {
  const m = session.membership
  return m ? [m.realm_id, m.member_id, m.person_id, m.role].join('/') : session.username
}

export function isOwnMembership(session: Session, realm: string | undefined, user: { id: string; name: string }) {
  if (!session.grove) return false
  const m = session.membership
  // Older panels only supplied a display name. Never fall back on a mismatch.
  return m ? m.realm_id === realm && m.member_id === user.id : (session.display_name || session.username) === user.name
}

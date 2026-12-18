"""Separate a person's stable reference from their authority in one Grove.

Only a verified local directory or a certified account supplies a binding.
The person ID is not a credential, lookup key for access, or Mesh grant.
"""
from dataclasses import dataclass
from hashlib import sha256
import json
import re

from . import grove, grove_accounts
from .peer.protocol import PeerError


PERSON_ID = re.compile(r'pid1-[a-f0-9]{48}')


def origin_person(public_key: bytes, member_id: str, creation: str | None = None) -> str:
    """Mint once at the origin. Old directories have no creation nonce.

    Domain separation keeps old memberships distinct even for cloned names.
    A new account uses its quorum-certified random creation request, never a
    password/device key. Carry the resulting ID, not this recipe, on transfer.
    """
    seed = grove.encoded(['spearmint.person.v1', public_key.hex(), member_id, creation])
    return 'pid1-' + sha256(seed).hexdigest()[:48]


def person_for(public_key: bytes, profile: dict) -> str | None:
    if profile.get('account_directory') and not profile['enabled']:
        return None  # An outstanding invitation is not a person.
    if 'person_id' not in profile:
        return origin_person(public_key, profile['id'])
    value = profile['person_id']
    if not isinstance(value, str) or not PERSON_ID.fullmatch(value):
        raise PeerError('CONFLICT', 'Grove 个人身份记录无效。')
    return value


@dataclass(frozen=True)
class Membership:
    realm_id: str
    member_id: str
    person_id: str | None
    name: str
    role: str
    enabled: bool
    epoch: int
    role_generation: int

    def require(self, realm_id: str, *, admin: bool = False):
        if (self.realm_id != realm_id or not self.enabled or self.person_id is None
                or admin and self.role != 'node_admin'):
            raise PeerError('DENIED', 'Grove administrator required' if admin else 'Active Grove membership required')
        return self

    def revision(self, db) -> list:
        # Keep the existing realm-scoped wire format during rolling upgrades.
        revision = grove_accounts.credential_version(db, self.member_id)
        if revision is None:
            row = db.execute('SELECT generation FROM grove_login_password WHERE user_id=?', (self.member_id,)).fetchone()
            revision = row['generation'] if row else 0
        return [self.realm_id, self.member_id, self.epoch, self.role_generation, revision]


def project(realm, profile, role, revoked: bool) -> Membership:
    return Membership(realm['id'], profile['id'], person_for(realm['public_key'], profile),
                      profile['name'], role['role'] if role else profile['role'],
                      bool(profile['enabled'] and not revoked), profile['epoch'], role['generation'] if role else 0)


def directory(db, realm, profiles):
    """Join the original directory, certified additions and local role changes once."""
    roles = {row['user_id']: row for row in db.execute('SELECT user_id,role,generation FROM grove_login_role')}
    revoked = {row[0] for row in db.execute('SELECT user_id FROM grove_login_revocation')}
    for profile in grove_accounts.profile_overlay(db, profiles):
        key = profile['id']
        yield profile, project(realm, profile, roles.get(key), key in revoked)


def resolve(db, realm_id: str, member_id: str, *, admin: bool = False) -> Membership:
    realm = db.execute('SELECT * FROM grove_realm WHERE id=?', (realm_id,)).fetchone()
    if realm is None:
        raise PeerError('DENIED', 'The Grove identity directory is unavailable')
    if realm['is_issuer']:
        users = grove.public_users(db, realm_id)
    else:
        try:
            data = grove.verified('directory', json.loads(realm['manifest']), realm['public_key'])
            if data['realm']['id'] != realm_id:
                raise ValueError
            users = data['users']
        except (KeyError, TypeError, ValueError) as error:
            raise PeerError('DENIED', 'The Grove identity directory is unavailable') from error
    profiles = grove_accounts.profile_overlay(db, users)
    profile = next((item for item in profiles if item['id'] == member_id), None)
    if profile is None:
        raise PeerError('DENIED', 'Active Grove membership required')
    role = db.execute('SELECT role,generation FROM grove_login_role WHERE user_id=?', (member_id,)).fetchone()
    revoked = db.execute('SELECT 1 FROM grove_login_revocation WHERE user_id=?', (member_id,)).fetchone()
    return project(realm, profile, role, bool(revoked)).require(realm_id, admin=admin)


def session_context(state, actor) -> dict | None:
    """Read the server-side session binding, never match a display name."""
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        row = db.execute('''SELECT r.id,r.name,r.public_key,a.user_id
                            FROM grove_account a JOIN grove_realm r ON r.singleton=1
                            JOIN session s ON s.account_id=a.account_id
                            WHERE a.account_id=? AND s.token_hash=?''', (actor.account_id, actor.token_hash)).fetchone()
        if row is None:
            return None
        records = grove_accounts.storage(db)['records'].values()
        entry = next((record for record in records if record['profile']['id'] == row['user_id']), None)
        # Issuer sign-in can precede the first directory sync on a new member.
        profile = entry['profile'] if entry else {'id': row['user_id']}
        from . import grove_metadata
        return {'person_id': person_for(row['public_key'], profile), 'realm_id': row['id'],
                'realm_name': grove_metadata.display_name(db, row), 'member_id': row['user_id'], 'role': actor.role}

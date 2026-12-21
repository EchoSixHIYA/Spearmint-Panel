"""Local Grove revocation. Only the pairing ID survives, never a reusable grant."""
import asyncio
import logging
import sqlite3

from . import grove_authorization
from .graft_access import paths
from .graft_routes import check
from .peer import graft_transport as wire
from .peer.grove_service_admin import require_admin_identity, require_member
from .peer.protocol import RANDOM_ID, PeerError, matches
from .state import StateError, audit

logger = logging.getLogger(__name__)
PAGE = 64


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS grove_graft_removed (
        realm TEXT NOT NULL, link TEXT NOT NULL, PRIMARY KEY(realm, link))''')


def removed(db, realm, link):
    return db.execute('SELECT 1 FROM grove_graft_removed WHERE realm=? AND link=?', (realm, link)).fetchone() is not None


def erase(db, realm, link, actor, source, *, must_exist=False):
    if removed(db, realm, link):
        return []
    row = db.execute('SELECT * FROM grove_graft WHERE id=?', (link,)).fetchone()
    check(not must_exist or row)
    check(not row or row['realm'] == realm and row['peer_code'])
    # Include route aliases so that targets close sessions even when the
    # gateway's normal release message arrives after the record is gone.
    aliases = [p['id'] for p in paths(db, row)] if row else []
    db.execute('INSERT INTO grove_graft_removed VALUES(?,?)', (realm, link))
    db.execute('DELETE FROM grove_graft_access WHERE parent=?', (link,))
    db.execute('DELETE FROM grove_graft WHERE realm=? AND id=?', (realm, link))
    audit(db, actor, source, 'grove.graft.remove', link)
    return aliases


class Removal:
    def remove_record(self, pair, params):
        from .grove_grafts import anchor
        link = params.get('id')
        check(matches(RANDOM_ID, link))
        with self.state.connect(write=True) as db:
            revision = require_admin_identity(db, self.local, pair, params.get('proof'), 'voters')
            members, _, realm = anchor(db, self.local)
            if pair:
                check(params.get('realm') == realm)
            aliases = erase(db, realm, link, revision[1], pair.node_id if pair else self.local,
                            must_exist=pair is None)
            return realm, list(members.origins), aliases

    async def forget_routes(self, link, aliases):
        self.prune(link)
        self.preferred.pop(link, None)
        for key in aliases:
            self.access_due.pop(key, None)
        await self.refresh_access()
        for service in ('terminals', 'service_deployments'):
            handler = getattr(self.remote, service, None)
            if handler and aliases:
                try:
                    await asyncio.to_thread(handler.disconnect_grafts, set(aliases))
                except (OSError, ValueError, StateError, sqlite3.Error):
                    logger.exception('Failed to clean up revoked graft sessions')

    async def remove_graft(self, link, proof):
        params = {'op': 'remove', 'id': link, 'proof': proof}
        realm, nodes, aliases = await self.remote.work(self.remove_record, None, params)
        await self.forget_routes(link, aliases)
        params['realm'] = realm

        async def send(node):
            try:
                async with asyncio.timeout(6):
                    result = await self.remote.call(node, wire.METHOD, params, diagnostic=True)
                return isinstance(result, dict) and result.get('removed') == link
            except (PeerError, OSError, TimeoutError):
                return False

        results = await asyncio.gather(*(send(n) for n in nodes if n != self.local))
        return {'id': link, 'unsynced': results.count(False)}

    def removal_status(self, pair, params):
        from .grove_grafts import anchor
        links = params.get('links')
        check(isinstance(links, list) and 0 < len(links) <= PAGE and all(matches(RANDOM_ID, i) for i in links))
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            require_member(db, self.local, pair)
            _, _, realm = anchor(db, self.local)
            check(params.get('realm') == realm)
            return {'removed': [link for link in links if removed(db, realm, link)]}

    def removal_sources(self):
        from .grove_grafts import anchor
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            if not db.execute('SELECT 1 FROM grove_graft WHERE peer_code IS NOT NULL LIMIT 1').fetchone():
                return None
            members, _, realm = anchor(db, self.local)
            links = dict(db.execute('SELECT id,gateway FROM grove_graft WHERE realm=? AND peer_code IS NOT NULL',
                                    (realm,)))
            if not links:
                return None
            _, current = grove_authorization.context(db)
            return realm, links, (set(current['voters']) | set(links.values())) & set(members.origins)

    def apply_removals(self, realm, reports):
        from .grove_grafts import anchor
        changes = {}
        with self.state.connect(write=True) as db:
            members, _, current_realm = anchor(db, self.local)
            check(current_realm == realm)
            _, current = grove_authorization.context(db)
            voters = set(current['voters'])
            for link, sources in reports.items():
                row = db.execute('SELECT gateway FROM grove_graft WHERE realm=? AND id=? AND peer_code IS NOT NULL',
                                 (realm, link)).fetchone()
                trusted = sources.intersection(members.origins)
                # An ordinary member's uncorroborated report cannot revoke a pairing.
                if row and (row['gateway'] in trusted or len(trusted & voters) > len(voters) // 2):
                    changes[link] = erase(db, realm, link, 'system', 'mesh')
        return changes

    async def reconcile_removals(self):
        # Recover a missed removal without persisting or replaying a user's login.
        sources = await self.remote.work(self.removal_sources)
        if not sources:
            return
        realm, links, nodes = sources
        reports = {}

        async def ask(node, batch):
            try:
                async with asyncio.timeout(2):
                    result = await self.remote.call(node, wire.METHOD, {
                        'op': 'removal-status', 'realm': realm, 'links': batch}, diagnostic=True)
                ids = result.get('removed') if isinstance(result, dict) else None
                if isinstance(ids, list) and len(ids) <= len(batch):
                    for link in ids:
                        if isinstance(link, str) and link in batch:
                            reports.setdefault(link, set()).add(node)
            except (PeerError, OSError, TimeoutError):
                pass

        pending = list(links)
        for start in range(0, len(pending), PAGE):
            batch = pending[start:start + PAGE]
            await asyncio.gather(*(ask(node, batch) for node in nodes if node != self.local))
        if reports:
            changes = await self.remote.work(self.apply_removals, realm, reports)
            for link, aliases in changes.items():
                await self.forget_routes(link, aliases)

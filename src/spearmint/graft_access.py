"""Additional pinned paths under one revocable graft consent."""
import asyncio
import json
import logging
from functools import lru_cache
from time import monotonic

from cryptography import x509

from . import grove
from .graft_routes import check, managed, token
from .peer import graft_transport as wire
from .peer.grove_service_admin import require_admin_identity, require_member
from .peer.protocol import NODE_ID, PeerError, parse_b64
from .state import audit

logger = logging.getLogger(__name__)
MAX_EXTRA = 3
DOMAIN = 'graft-access'
SIDES = ('own_code', 'peer_code')


def initialize(db):
    db.execute('''CREATE TABLE IF NOT EXISTS grove_graft_access (
        parent TEXT NOT NULL, side TEXT NOT NULL, version INTEGER NOT NULL, envelope TEXT NOT NULL,
        PRIMARY KEY(parent,side))''')


@lru_cache(maxsize=256)
def endpoint(code):
    claim = wire.inspect_code(code, fresh=False)
    return claim['node'], claim['host']


def validate_codes(base, codes):
    root = wire.inspect_code(base, fresh=False)
    check(isinstance(codes, list) and len(codes) <= MAX_EXTRA and root.get('management') == 2)
    nodes = {root['node']}
    for code in codes:
        claim = wire.inspect_code(code, fresh=False)
        check(claim.get('management') == 2 and claim['node'] not in nodes
              and claim['link'] == root['link'] and claim['realm'] == root['realm']
              and claim['reply_to'] == 'access-' + wire.digest(base))
        nodes.add(claim['node'])
    return nodes


@lru_cache(maxsize=128)
def verify(base, raw):
    root = wire.inspect_code(base, fresh=False)
    cert = x509.load_der_x509_certificate(parse_b64(root['cert'], 1024))
    data = grove.verified(DOMAIN, json.loads(raw), cert.public_key().public_bytes_raw(), limit=10000)
    check(data.get('anchor') == wire.digest(base) and type(data.get('version')) is int
          and 0 < data['version'] < 2**63)
    validate_codes(base, data.get('codes'))
    return data['version'], tuple(data['codes'])


def roster(db, row, side):
    entry = db.execute('SELECT envelope FROM grove_graft_access WHERE parent=? AND side=?',
                       (row['id'], side)).fetchone()
    if not entry or not managed(row):
        return 0, (), None
    version, codes = verify(row[side], entry[0])
    return version, codes, json.loads(entry[0])


def store(db, row, side, envelope):
    check(managed(row))
    raw = json.dumps(envelope, sort_keys=True, separators=(',', ':'))
    version, codes = verify(row[side], raw)
    previous, existing, _ = roster(db, row, side)
    if version <= previous:
        check(version < previous or codes == existing)
        return False
    db.execute('INSERT OR REPLACE INTO grove_graft_access VALUES(?,?,?,?)', (row['id'], side, version, raw))
    return True


def paths(db, row, members=None):
    # The original TLS pair keeps its ID. A new certificate or endpoint gets its
    # own channel ID, symmetric on the two sides and scoped to this pairing.
    version, own, _ = roster(db, row, 'own_code')
    _, peer, _ = roster(db, row, 'peer_code')
    for a in (row['own_code'], *own):
        gateway, host = endpoint(a)
        if members is not None and gateway not in members:
            continue
        for b in (row['peer_code'], *peer):
            remote, other_host = endpoint(b)
            if members is not None and remote in members:
                continue
            key = row['id']
            if a != row['own_code'] or b != row['peer_code']:
                key = token(DOMAIN, key, *sorted((wire.digest(a), wire.digest(b))))
            yield {**row, 'id': key, 'parent': row['id'], 'gateway': gateway, 'origin': row['gateway'],
                   'own_code': a, 'peer_code': b, 'version': version, 'dialable': bool(host or other_host)}


def resolve(db, link):
    row = db.execute('SELECT * FROM grove_graft WHERE id=?', (link,)).fetchone()
    if row:
        return row
    for row in db.execute('''SELECT * FROM grove_graft WHERE peer_code IS NOT NULL
                             AND id IN (SELECT parent FROM grove_graft_access)'''):
        for path in paths(db, row):
            if path['id'] == link:
                return path
    return None


class Access:
    def access_record(self, db, link, *, enabled=True):
        from .grove_grafts import anchor, approved
        row = db.execute('SELECT * FROM grove_graft WHERE id=? AND peer_code IS NOT NULL', (link,)).fetchone()
        members, name, realm = anchor(db, self.local)
        check(row and row['realm'] == realm and row['gateway'] in members.origins and managed(row))
        if enabled:
            approved(db, self.local, link)
        return row, members, name

    def offer(self, pair, link):
        from urllib.parse import urlsplit
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            require_member(db, self.local, pair)
            row, members, name = self.access_record(db, link)
            check(pair.node_id == row['gateway'] and self.local != pair.node_id)
            profile = db.execute('SELECT listen_port FROM mesh_profile').fetchone()
            check(profile)
            host = urlsplit(members.origins[self.local]).hostname
            return {'code': wire.issue(self.state.signing_key(), link, members.realm_id, name, host,
                                       profile[0], 'access-' + wire.digest(row['own_code']))}

    def selection(self, db, pair, data):
        revision = require_admin_identity(db, self.local, pair, data.get('proof'), 'voters')
        row, members, _ = self.access_record(db, data['id'])
        version, codes, _ = roster(db, row, 'own_code')
        nodes = data.get('nodes')
        check(row['gateway'] == self.local and isinstance(nodes, list) and len(nodes) <= MAX_EXTRA
              and all(isinstance(n, str) and NODE_ID.fullmatch(n) and n in members.origins
                      and n != self.local for n in nodes) and len(set(nodes)) == len(nodes))
        if type(data.get('version')) is not int or data['version'] != version:
            raise PeerError('CONFLICT', '接入点已更改，请刷新后重试。')
        return row, revision, {endpoint(c)[0]: c for c in codes}

    def sign_selection(self, pair, data, codes=None):
        with self.state.connect(write=codes is not None) as db:
            if codes is None:
                db.execute('BEGIN')
            row, revision, previous = self.selection(db, pair, data)
            if codes is None:
                return previous
            check(validate_codes(row['own_code'], codes) == {self.local, *data['nodes']})
            claim = {'anchor': wire.digest(row['own_code']), 'version': data['version'] + 1, 'codes': codes}
            envelope = grove.signed(DOMAIN, claim, self.state.signing_key())
            store(db, row, 'own_code', envelope)
            audit(db, revision[1], pair.node_id if pair else self.local, 'grove.graft.access', row['id'],
                  reason=str(len(codes) + 1))
            return envelope

    async def select_access(self, pair, data):
        previous = await self.remote.work(self.sign_selection, pair, data)

        async def fetch(node):
            if node in previous:
                return previous[node]
            reply = await self.remote.call(node, wire.METHOD, {'op': 'access-offer', 'id': data['id']}, diagnostic=True)
            check(endpoint(reply['code'])[0] == node)
            return reply['code']

        codes = list(await asyncio.gather(*(fetch(n) for n in data['nodes'])))
        await self.remote.work(self.sign_selection, pair, data, codes)
        await self.refresh_access()
        unsynced = await self.publish_access(data['id'])
        await self.exchange_access(data['id'])
        return {'id': data['id'], 'unsynced': unsynced}

    async def refresh_access(self):
        async with self.access_lock:
            self.transport.configure(await asyncio.to_thread(self.active))
            self.transport.reconnect()

    def switch_access(self, pair, data):
        with self.state.connect(write=True) as db:
            revision = require_admin_identity(db, self.local, pair, data.get('proof'), 'voters')
            row, members, _ = self.access_record(db, data['id'], enabled=False)
            enabled, generation = data.get('enabled'), data.get('generation')
            check(type(enabled) is bool and type(generation) is int and 0 < generation < 2**63)
            if enabled:
                self.check_available(db, row['realm'], row['id'], wire.inspect_code(row['peer_code'], fresh=False)['realm'])
            check(generation > row['generation'] or generation == row['generation'] and not enabled)
            db.execute('UPDATE grove_graft SET enabled=?,generation=?,approval=? WHERE id=?',
                       (int(enabled), generation, json.dumps(revision), row['id']))
            audit(db, revision[1], pair.node_id if pair else self.local, 'grove.graft.switch',
                  row['id'], reason='on' if enabled else 'off')
            return list(members.origins)

    async def switch_all(self, row, enabled, proof):
        # Send the original admin proof directly. A failed primary must not block a cut.
        params = {'op': 'access-switch', 'id': row['id'], 'generation': row['generation'] + 1,
                  'enabled': enabled, 'proof': proof}
        nodes = await self.remote.work(self.switch_access, None, params)
        self.prune(row['id'])
        await self.refresh_access()

        async def send(node):
            try:
                await self.remote.call(node, wire.METHOD, params, diagnostic=True)
                return True
            except (PeerError, OSError, TimeoutError):
                return False
        results = await asyncio.gather(*(send(n) for n in nodes if n != self.local))
        return {'id': row['id'], 'unsynced': results.count(False)}

    def access_state(self, pair, link):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            require_member(db, self.local, pair)
            row, _, _ = self.access_record(db, link, enabled=False)
            return {'docs': {side: roster(db, row, side)[2] for side in SIDES},
                    'enabled': row['enabled'], 'generation': row['generation']}

    def recover_access(self, node, link, result):
        with self.state.connect(write=True) as db:
            row, members, _ = self.access_record(db, link, enabled=False)
            check(node in members.origins)
            origins = {p['gateway'] for p in paths(db, row, members.origins)}
            check(node in origins)
            for side in SIDES:
                if doc := result['docs'].get(side):
                    store(db, row, side, doc)
            # A returning gateway can learn a missed stop from another selected
            # gateway. A peer response alone cannot grant or resume consent.
            version = result.get('generation')
            if (result.get('enabled') == 0 and type(version) is int
                    and row['generation'] <= version < 2**63 and (row['enabled'] or version > row['generation'])):
                db.execute('UPDATE grove_graft SET enabled=0,generation=? WHERE id=?', (version, link))
                return True
            return False

    async def reconcile_access(self):
        gateways = set()
        for path in await self.remote.work(self.rows):
            if managed(path) and path['gateway'] != self.local:
                gateways.add((path['parent'], path['gateway']))

        async def pull(link, node):
            try:
                async with asyncio.timeout(3):
                    result = await self.remote.call(node, wire.METHOD, {'op': 'access-state', 'id': link}, diagnostic=True)
                if await self.remote.work(self.recover_access, node, link, result):
                    self.prune(link)
            except (PeerError, OSError, TimeoutError, ValueError, KeyError, TypeError, AttributeError):
                pass
        await asyncio.gather(*(pull(*item) for item in gateways))

    def documents(self, link):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            row, members, _ = self.access_record(db, link, enabled=False)
            return {side: roster(db, row, side)[2] for side in SIDES}, members.origins

    def receive_access(self, link, docs, pair=None):
        with self.state.connect(write=True) as db:
            if pair is not None:
                require_member(db, self.local, pair)
            row, _, _ = self.access_record(db, link, enabled=pair is None)
            changed = False
            check(isinstance(docs, dict) and docs.keys() <= set(SIDES))
            for side, envelope in docs.items():
                if envelope is not None:
                    changed |= store(db, row, side, envelope)
            return changed

    async def publish_access(self, link):
        docs, nodes = await self.remote.work(self.documents, link)
        if not any(docs.values()):
            return 0

        async def send(node):
            try:
                await self.remote.call(node, wire.METHOD, {'op': 'access-sync', 'id': link, 'docs': docs},
                                       diagnostic=True)
                return True
            except (PeerError, TimeoutError, OSError):
                return False
        return (await asyncio.gather(*(send(n) for n in nodes if n != self.local))).count(False)

    async def accept_access(self, link, document):
        # The foreign bridge may only announce its own signed endpoints.
        if document and await self.remote.work(self.receive_access, link, {'peer_code': document}):
            await self.refresh_access()
            async def distribute():
                try:
                    await self.publish_access(link)
                except (PeerError, OSError, TimeoutError) as exc:
                    logger.debug('Graft endpoint distribution pending: %s', exc)
            task = asyncio.create_task(distribute())
            self.cleanups.add(task)
            task.add_done_callback(self.cleanups.discard)

    async def exchange_access(self, parent=None):
        # Exchange once per connected gateway and logical link, not per route.
        seen = set()
        for key, session in list(self.transport.channels.items()):
            binding = self.transport.bindings.get(key)
            if not binding or not all(c.get('management') == 2 for c in binding[:2]):
                continue
            link = binding[0]['link']
            if link in seen or parent and parent != link:
                continue
            if not parent and self.access_due.get(key) == session.connection_id and monotonic() < self.next_access:
                continue
            try:
                docs, _ = await self.remote.work(self.documents, link)
                reply, _ = await self.forward(key, {'op': 'access', 'document': docs['own_code']}, session.connection_id)
                await self.accept_access(link, reply.get('document'))
                self.access_due[key] = session.connection_id
                seen.add(link)
            except (PeerError, TimeoutError, OSError) as exc:
                logger.debug('Graft endpoint exchange pending: %s', exc)
        if monotonic() >= self.next_access:
            self.next_access = monotonic() + 30
            self.access_due = {k: v for k, v in self.access_due.items() if k in self.transport.channels}

"""Mutually approved, reversible node management. No membership or Mesh pairing writes."""
import asyncio
import json
import logging
import sqlite3
from hashlib import sha256
from secrets import token_hex
from time import monotonic, time
from urllib.parse import urlsplit

from . import graft_access, graft_removal, grove, grove_authorization, grove_metadata
from .graft_routes import Routes, SERVICE, WORKSPACE, check, managed, mesh_directions, scope, token, trail, validate_request
from .peer import graft_transport as wire
from .peer.grove_endpoints import trusted_members
from .peer.grove_service_admin import (
    GroveServiceAdmin, admin_revision, require_admin_identity, require_member, source_grant,
)
from .peer.protocol import NODE_ID, RANDOM_ID, PeerError
from .state import StateError, audit

logger = logging.getLogger(__name__)


def anchor(db, local):
    members = trusted_members(db, local, operational=True)
    if not members:
        raise PeerError('OFFLINE', '正在等待本 Grove 同步。')
    row = db.execute('SELECT id,name,public_key FROM grove_realm').fetchone()
    return members, grove_metadata.display_name(db, row), sha256(grove.encoded([row['id'], bytes(row['public_key']).hex()])).hexdigest()


def approved(db, local, link):
    row = graft_access.resolve(db, link)
    check(row and row['peer_code'] and row['enabled'])
    members, _, realm = anchor(db, local)
    check(realm == row['realm'] and row['gateway'] in members.origins)
    if 'parent' in row.keys():
        check(row['origin'] in members.origins and graft_access.endpoint(row['peer_code'])[0] not in members.origins)
    revision = json.loads(row['approval'])
    check(admin_revision(db, members.realm_id, revision[1]) == revision)
    return row


def revision_hash(row, principal):
    return sha256(grove.encoded([row['realm'], row['id'], row['generation'], row['approval'], principal])).hexdigest()


def operation_valid(db, operation, local, signature):
    try:
        row = approved(db, local, operation['source'][6:])
        return revision_hash(row, operation['actor']) == signature
    except PeerError:
        return False


class Operator(GroveServiceAdmin):
    @property
    def graft_channel(self):
        return self.authorization['channel']

    @property
    def operation_actor(self):
        return 'graft-' + self.authorization['principal']

    @property
    def address(self):
        return 'graft:' + self.authorization['id']

    def require(self, db):
        if self.peer:
            require_member(db, self.local_id, self.peer)
        check((self.authorization['id'], self.authorization['channel']) not in
              self.authorization['routes'].closed_channels)
        row = approved(db, self.local_id, self.authorization['id'])
        check(row['gateway'] == (self.peer.node_id if self.peer else self.local_id)
              and self.authorization['generation'] == row['generation'])

    def require_current_identity(self, db):
        self.require(db)

    def operation_key(self, version, request_id):
        return f'grove-user-admin:{version}:{revision_hash(self.authorization, self.operation_actor)}:{request_id}'


class Grafts(graft_removal.Removal, graft_access.Access, Routes):
    def __init__(self, state, remote):
        self.state, self.remote, self.local = state, remote, remote.local_id
        self.init_routes()
        self.transport = wire.Transport(state, self.local, self.incoming, self.disconnected)
        self.targets = {}
        self.lock = asyncio.Lock()
        self.access_lock = asyncio.Lock()
        self.epoch = 0
        self.access_due, self.next_access = {}, 0
        self.preferred = {}
        with state.connect(write=True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS grove_graft (
                id TEXT PRIMARY KEY, realm TEXT NOT NULL, gateway TEXT NOT NULL, approval TEXT NOT NULL,
                own_code TEXT NOT NULL, peer_code TEXT, enabled INTEGER NOT NULL, generation INTEGER NOT NULL)''')
            graft_access.initialize(db)
            graft_removal.initialize(db)

    def directory_info(self):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            return anchor(db, self.local)

    def rows(self, expanded=True):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            rows = list(db.execute('SELECT * FROM grove_graft WHERE peer_code IS NOT NULL'))
            if not rows:
                return []
            members, _, realm = anchor(db, self.local)
            base = [dict(r) for r in rows if r['realm'] == realm and r['gateway'] in members.origins]
            if not expanded:
                return base
            return [p for r in base for p in graft_access.paths(db, r, members.origins)]

    def active(self):
        with self.state.connect(read_only=True) as db:
            links = {}
            db.execute('BEGIN')
            for item in db.execute('SELECT id FROM grove_graft WHERE enabled=1 AND peer_code IS NOT NULL'):
                try:
                    row = approved(db, self.local, item[0])
                    members, _, _ = anchor(db, self.local)
                    for path in graft_access.paths(db, row, members.origins):
                        if path['gateway'] == self.local and path['dialable']:
                            links[path['id']] = (path['own_code'], path['peer_code'])
                except PeerError:
                    continue
            return links

    async def run(self):
        try:
            while True:
                try:
                    if self.next_access <= monotonic():
                        try:
                            await self.reconcile_removals()
                        except (PeerError, StateError, OSError, sqlite3.Error, ValueError) as exc:
                            logger.debug('Graft removal reconciliation pending: %s', exc)
                        await self.reconcile_access()
                    async with self.lock:
                        await self.refresh_access()
                    await self.exchange_access()
                except (PeerError, StateError, OSError, sqlite3.Error, ValueError) as exc:
                    logger.debug('Graft refresh: %s', exc)
                await asyncio.sleep(5)
        finally:
            await self.transport.close()
            if self.cleanups:
                await asyncio.gather(*self.cleanups, return_exceptions=True)

    def authorize(self, actor, scope='voters'):
        check(actor.grove)
        return source_grant(self.state, self.local, None, actor, scope)

    @staticmethod
    def check_available(db, realm, link, peer_realm):
        for existing in db.execute('SELECT peer_code FROM grove_graft WHERE realm=? AND enabled=1 AND id!=?',
                                   (realm, link)):
            if wire.inspect_code(existing[0], fresh=False)['realm'] == peer_realm:
                raise PeerError('CONFLICT', '已与此 Grove 配对，请先切断原嫁接。')

    def change(self, data, proof, pair=None):
        action, link = data.get('action'), data.get('id')
        with self.state.connect(write=True) as db:
            revision = require_admin_identity(db, self.local, pair, proof, 'voters')
            members, name, realm = anchor(db, self.local)
            check(action in ('invite', 'accept', 'confirm', 'switch', 'sync'))
            if action in ('switch', 'sync'):
                check(isinstance(link, str) and RANDOM_ID.fullmatch(link))
                row = db.execute('SELECT * FROM grove_graft WHERE id=? AND realm=? AND peer_code IS NOT NULL',
                                 (link, realm)).fetchone()
                check(row and row['gateway'] == self.local)
                enabled = data.get('enabled') if action == 'switch' else bool(row['enabled'])
                check(type(enabled) is bool)
                if action == 'switch' and enabled:
                    self.check_available(db, realm, link, wire.inspect_code(row['peer_code'], fresh=False)['realm'])
                if action != 'sync' or enabled:
                    db.execute('UPDATE grove_graft SET enabled=?,approval=?,generation=generation+1 WHERE id=?',
                               (int(enabled), json.dumps(revision), link))
            else:
                check(pair is None)
                profile = db.execute('SELECT listen_port FROM mesh_profile').fetchone()
                if not profile:
                    raise PeerError('OFFLINE', '请在已启用 Mesh 监听的节点发起嫁接。')
                host = urlsplit(members.origins[self.local]).hostname
                def make(key, reply=''):
                    return wire.issue(self.state.signing_key(), key, members.realm_id, name, host, profile[0], reply)
                if action == 'invite':
                    link = token_hex(16)
                    code = make(link)
                    for pending in db.execute('SELECT id,own_code FROM grove_graft WHERE peer_code IS NULL'):
                        if wire.inspect_code(pending[1], fresh=False)['issued'] < int(time()) - wire.TTL:
                            db.execute('DELETE FROM grove_graft WHERE id=?', (pending[0],))
                    db.execute('INSERT INTO grove_graft VALUES(?,?,?,?,?,NULL,0,0)',
                               (link, realm, self.local, json.dumps(revision), code))
                    audit(db, revision[1], self.local, 'grove.graft.invite', link)
                    return {'code': code, 'id': link}
                code = data.get('code')
                peer = wire.inspect_code(code)
                link = peer['link']
                check(not graft_removal.removed(db, realm, link))
                check(peer['realm'] != members.realm_id and peer['node'] not in members.origins)
                if not (peer['host'] or wire.public_host(host)):
                    raise PeerError('OFFLINE', '至少一端需要可达的公网 Mesh 地址，请在公网节点的面板配对。')
                self.check_available(db, realm, link, peer['realm'])
                if action == 'accept':
                    check(not peer['reply_to'] and not db.execute('SELECT 1 FROM grove_graft WHERE id=?', (link,)).fetchone())
                    answer = make(link, wire.digest(code))
                    db.execute('INSERT INTO grove_graft VALUES(?,?,?,?,?,?,1,1)',
                               (link, realm, self.local, json.dumps(revision), answer, code))
                else:
                    row = db.execute('SELECT * FROM grove_graft WHERE id=? AND realm=? AND peer_code IS NULL',
                                     (link, realm)).fetchone()
                    check(row and row['gateway'] == self.local and peer['reply_to'] == wire.digest(row['own_code']))
                    wire.inspect_code(row['own_code'])
                    db.execute('UPDATE grove_graft SET peer_code=?,approval=?,enabled=1,generation=2 WHERE id=?',
                               (code, json.dumps(revision), link))
            audit(db, revision[1], pair.node_id if pair else self.local, 'grove.graft.' + action, link,
                  reason=('on' if enabled else 'off') if action == 'switch' else None)
            return {'id': link, **({'code': answer} if action == 'accept' else {})}

    def provision(self, pair, params):
        data = params['record']
        with self.state.connect(write=True) as db:
            revision = require_admin_identity(db, self.local, pair, params['proof'], 'voters')
            members, _, realm = anchor(db, self.local)
            own = wire.inspect_code(data['own_code'], fresh=False)
            other = wire.inspect_code(data['peer_code'], fresh=False)
            check(not graft_removal.removed(db, realm, own['link']))
            check(data['gateway'] == pair.node_id == own['node'] and realm == data['realm']
                  and members.realm_id == own['realm'] != other['realm'] and other['node'] not in members.origins
                  and own['link'] == other['link'] == data['id'] and data['enabled'] in (0, 1)
                  and type(data['generation']) is int and data['generation'] > 0
                  and (own['reply_to'] == wire.digest(data['peer_code']) or other['reply_to'] == wire.digest(data['own_code'])))
            old = db.execute('SELECT * FROM grove_graft WHERE id=?', (data['id'],)).fetchone()
            check(not old or old['gateway'] == pair.node_id and old['generation'] <= data['generation']
                  and old['own_code'] == data['own_code'] and old['peer_code'] == data['peer_code']
                  and (old['generation'] != data['generation'] or data['enabled'] == old['enabled']))
            db.execute('INSERT OR REPLACE INTO grove_graft VALUES(?,?,?,?,?,?,?,?)',
                       (data['id'], realm, pair.node_id, json.dumps(revision), data['own_code'], data['peer_code'],
                        data['enabled'], data['generation']))
            audit(db, revision[1], pair.node_id, 'grove.graft.sync', data['id'])
        return {}

    async def publish(self, link, proof=None):
        record = next((r for r in await asyncio.to_thread(self.rows, False) if r['id'] == link), None)
        if not record:
            raise PeerError('CONFLICT', '这条连接已移除，请刷新列表。')
        members, _, _ = await self.remote.work(self.directory_info)

        async def send(node):
            try:
                params = ({'op': 'provision', 'record': record, 'proof': proof} if proof is not None else
                          {'op': 'state', 'id': link, 'enabled': record['enabled'], 'generation': record['generation']})
                await self.remote.call(node, wire.METHOD, params, diagnostic=True)
                return True
            except PeerError:
                return False

        results = await asyncio.gather(*(send(n) for n in members.origins if n != self.local))
        missed = results.count(False)
        if managed(record):
            missed = max(missed, await self.publish_access(link))
        return missed

    def prune(self, link):
        self.epoch += 1
        self.targets = {n: v for n, v in self.targets.items() if v['link'] != link and v.get('parent') != link}

    async def manage(self, actor, data):
        proof = await self.remote.work(self.authorize, actor)
        link, action = data.get('id'), data.get('action')
        if action == 'remove':
            return await self.remove_graft(link, proof)
        if action == 'inspect':
            peer = wire.inspect_code(data.get('code'))
            return {k: peer[k] for k in ('name', 'node', 'realm', 'reply_to', 'host', 'port')}
        if action in ('switch', 'sync', 'access'):
            row = next((r for r in await self.remote.work(self.rows, False) if r['id'] == link), None)
            check(row)
            if action == 'switch' and managed(row):
                paths = await self.remote.work(self.rows)
                if any(p['parent'] == link and p['version'] for p in paths):
                    return await self.switch_all(row, data.get('enabled'), proof)
            if action == 'access':
                params = {'op': 'access-select', 'proof': proof, 'id': link,
                          'nodes': data.get('nodes'), 'version': data.get('version')}
                if row['gateway'] == self.local:
                    return await self.select_access(None, params)
                return await self.remote.call(row['gateway'], wire.METHOD, params, diagnostic=True)
            if row['gateway'] != self.local:
                check(action == 'switch' and type(data.get('enabled')) is bool)
                result = await self.remote.call(row['gateway'], wire.METHOD,
                    {'op': 'switch', 'id': link, 'enabled': data['enabled'], 'proof': proof}, diagnostic=True)
                self.prune(link)
                return result
        async with self.lock:
            result = await self.remote.work(self.change, data, proof)
            if action != 'invite':
                self.prune(result['id'])
                await self.refresh_access()
                result['unsynced'] = await self.publish(result['id'], proof)
            return result

    def mirror_switch(self, pair, params):
        # A state notification can suspend/resume an existing consent, never install a new one.
        with self.state.connect(write=True) as db:
            require_member(db, self.local, pair)
            _, _, realm = anchor(db, self.local)
            row = db.execute('SELECT * FROM grove_graft WHERE id=? AND realm=? AND gateway=?',
                             (params['id'], realm, pair.node_id)).fetchone()
            check(row and params.get('enabled') in (0, 1) and type(params.get('generation')) is int)
            if params['generation'] > row['generation']:
                db.execute('UPDATE grove_graft SET enabled=?,generation=? WHERE id=?',
                           (params['enabled'], params['generation'], params['id']))
        return {}

    def snapshot(self, members, profiles):
        if getattr(self.remote, 'adaptive', None):
            self.remote.adaptive.watch_statuses()
        statuses = {s['node_id']: s for s in self.remote.statuses()}
        result = []
        for node in members.origins:
            status = statuses.get(node, {})
            online = self.local == node or status.get('status') == 'online'
            path = [self.local] if self.local == node else status.get('path') or [self.local, node]
            result.append({'node_id': node, 'profile': profiles.get(node, {}), 'path': path if online else [],
                           'path_directions': mesh_directions(statuses, path) if online else [],
                           'rtt_ms': status.get('rtt_ms')})
        return {'nodes': result}

    def execute(self, pair, params):
        validate_request(params)
        principal = params.get('principal')
        check(isinstance(principal, str) and RANDOM_ID.fullmatch(principal) and params['target'] == self.local)
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            row = approved(db, self.local, params['link'])
            check(params.get('generation') == row['generation'])
            full = managed(row)
            action, body = params['action'], params['body']
            check(full or action in SERVICE)
            channel = params.get('channel', '')
            check(not full or isinstance(channel, str) and RANDOM_ID.fullmatch(channel))
            actor = Operator(self.local, pair, json.loads(row['approval']),
                             {**row, 'principal': principal, 'channel': channel, 'routes': self},
                             ('services' if action == 'detail' else scope(action)) if full
                             else grove_authorization.SERVICE_CONTROL)
            actor.require(db)
        if action in WORKSPACE:
            return self.remote.workspace.request(actor, action, body)
        if action == 'profile':
            check(body.keys() == {'note', 'node_type', 'icon'} and isinstance(body['note'], str))
            return grove_metadata.save_profile(self.state, actor, self.local, body['note'],
                                               node_type=body['node_type'], icon=body['icon'])
        group, _, verb = action.partition('.')
        if group == 'terminal':
            check(body.keys() == {'owner', 'session', 'data'} and isinstance(body['owner'], str)
                  and RANDOM_ID.fullmatch(body['owner']))
            return self.remote.terminals.request(actor, actor.address + ':' + channel,
                token(principal, body['owner']), body['session'], verb, body['data'])
        if group == 'deploy':
            return self.remote.service_deployments.request(actor, verb, body)
        if group == 'setup':
            return self.remote.service_setup.setup(actor, verb, body)
        result = self.remote.service_as(actor, action, body)
        if action == 'catalog':
            return {'services': result['services'], 'catalog_controls_only': not full}
        return result

    def permission(self, link):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            row = approved(db, self.local, link)
            check(row['gateway'] == self.local)
            members, name, _ = anchor(db, self.local)
            return row['generation'], members, managed(row), name

    async def verify_bridge(self, link):
        for attempt in range(3):
            try:
                return await self.remote.work(self.permission, link)
            except sqlite3.OperationalError as exc:
                if getattr(exc, 'sqlite_errorcode', None) not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise
                if attempt == 2:
                    raise PeerError('BUSY', '本机正在更新服务状态，请稍后重试。') from exc
                await asyncio.sleep(.05 * (attempt + 1))

    async def incoming(self, link, params, connection=None):
        generation, members, full, name = await self.verify_bridge(link)
        session = self.transport.channels.get(link)
        check(session and session.connection_id == connection and not session.closed)
        op = params.get('op')
        if op == 'access':
            check(full and link in self.transport.bindings)
            parent = self.transport.bindings[link][0]['link']
            await self.accept_access(parent, params.get('document'))
            docs, _ = await self.remote.work(self.documents, parent)
            return {'document': docs['own_code']}
        if op == 'snapshot':
            local = self.snapshot(members, await self.remote.work(grove_metadata.profiles, self.state))
            local['name'] = name
            if full:
                await self.expand(link, generation, local, params, members.realm_id)
            return local
        parent = params.get('parent', '')
        check(parent == '' or full and isinstance(parent, str) and RANDOM_ID.fullmatch(parent))
        key = link, connection, parent
        channel = token(*key)
        if op == 'release' and parent:
            self.schedule_release(key)
            return {}
        check(op == 'work')
        validate_request(params)
        target, action = params['target'], params['action']
        via = trail(params.get('via', []))
        check(full or action in SERVICE and not via)
        principal = params.get('principal')
        check(isinstance(principal, str) and RANDOM_ID.fullmatch(principal))
        if via:
            check(target not in members.origins)
            onward, expected = via[0]
            row = next((r for r in await self.remote.work(self.rows) if r['id'] == onward), None)
            check(row and row['gateway'] in members.origins)
        else:
            check(target in members.origins)
        check(self.transport.channels.get(link) is session and (link, channel) not in self.closed_channels)
        # Scope downstream cleanup to this exact incoming channel, not every user of the onward link.
        if action.startswith(('terminal.', 'deploy.')):
            check(key in self.branches or len(self.branches) < 2048)
            self.branches.setdefault(key, set()).add((row['gateway'], onward, expected) if via else (target, '', ''))
        command = {'op': 'work', 'principal': token(link, principal), 'target': target,
                   'action': action, 'body': params['body']}
        if via:
            return await self.relay(link, generation, row, {**command, 'parent': channel, 'via': via[1:]}, expected)
        request = {**command, 'op': 'execute', 'link': link, 'generation': generation, 'channel': channel}
        if target == self.local:
            return await self.remote.work(self.execute, None, request)
        return await self.remote.call(target, wire.METHOD, request, diagnostic=True)

    async def forward(self, link, command, expected=None):
        session = self.transport.channels.get(link)
        if not session or session.closed or expected and session.connection_id != expected:
            raise PeerError('OFFLINE', '嫁接尚未连通，或对方已关闭开关。')
        _, _, full, _ = await self.verify_bridge(link)
        check(self.transport.channels.get(link) is session)
        if command['op'] == 'work':
            check(full or command['action'] in SERVICE and not command.get('via'))
        result = await session.call(wire.METHOD, command)
        if session is not self.transport.channels.get(link):
            raise PeerError('OFFLINE', '嫁接连接已切断。')
        return result, session

    async def mesh(self, pair, params):
        op = params.get('op')
        link = params.get('id')
        if op == 'removal-status':
            return await self.remote.work(self.removal_status, pair, params)
        if op == 'remove':
            check(pair is not None)
            _, _, aliases = await self.remote.work(self.remove_record, pair, params)
            await self.forget_routes(link, aliases)
            return {'removed': link}
        if op == 'provision':
            check(isinstance(params.get('record'), dict) and 'proof' in params)
            try:
                return await self.remote.work(self.provision, pair, params)
            except (TypeError, KeyError, ValueError) as exc:
                raise PeerError('INVALID_REQUEST', '嫁接同步记录无效。') from exc
        if op == 'execute':
            check(isinstance(params.get('link'), str) and RANDOM_ID.fullmatch(params['link']))
            return await self.remote.work(self.execute, pair, params)
        check(isinstance(link, str) and RANDOM_ID.fullmatch(link))
        if op == 'access-offer':
            return await self.remote.work(self.offer, pair, link)
        if op == 'access-state':
            return await self.remote.work(self.access_state, pair, link)
        if op == 'access-switch':
            await self.remote.work(self.switch_access, pair, params)
            self.prune(link)
            await self.refresh_access()
            return {}
        if op == 'access-select':
            return await self.select_access(pair, params)
        if op == 'access-sync':
            if await self.remote.work(self.receive_access, link, params.get('docs'), pair):
                await self.refresh_access()
            return {}
        if op in ('relay', 'release'):
            return await self.relay_rpc(pair, params)
        if op == 'state':
            await self.remote.work(self.mirror_switch, pair, params)
            self.prune(link)
            await self.refresh_access()
            return {}
        if op == 'switch':
            async with self.lock:
                result = await self.remote.work(self.change, {'action': 'switch', 'id': link,
                                                'enabled': params.get('enabled')}, params.get('proof'), pair)
                self.prune(link)
                await self.refresh_access()
                result['unsynced'] = await self.publish(link)
                return result
        check(op in ('snapshot', 'work', 'access-health'))
        def verify_source():
            with self.state.connect(read_only=True) as db:
                db.execute('BEGIN')
                return require_admin_identity(db, self.local, pair, params.get('proof'), self.request_scope(params))
        return await self.outgoing(link, params, await self.remote.work(verify_source))

    @staticmethod
    def request_scope(params):
        return grove_authorization.SERVICE_CONTROL if params['op'] in ('snapshot', 'access-health') else scope(params.get('action'))

    async def outgoing(self, link, params, revision):
        if params['op'] == 'access-health':
            return {'ready': [key for key, session in self.transport.channels.items()
                              if not session.closed and key in self.transport.bindings
                              and self.transport.bindings[key][0]['link'] == link]}
        if params['op'] == 'snapshot':
            request = {'op': 'snapshot'}
            binding = self.transport.bindings.get(link)
            if binding and all(c.get('management') == 2 for c in binding[:2]):
                request['visited'] = [binding[0]['realm']]
            result, session = await self.forward(link, request)
            return self.bridge_snapshot(link, result, session)
        validate_request(params)
        session = self.transport.channels.get(link)
        check(session and params.get('connection') == session.connection_id)
        principal = sha256(grove.encoded([link, *revision])).hexdigest()[:32]
        result, _ = await self.forward(link, {'op': 'work', 'principal': principal, 'target': params['target'],
            'via': trail(params.get('via', [])), 'action': params['action'], 'body': params['body']}, params['connection'])
        return result

    async def via(self, gateway, actor, params):
        proof = await self.remote.work(self.authorize, actor, self.request_scope(params))
        if gateway == self.local:
            return await self.outgoing(params['id'], params, grove_authorization.revision(proof))
        return await self.remote.call(gateway, wire.METHOD, {**params, 'proof': proof}, diagnostic=True)

    async def request(self, node, actor, action, body, connection=None):
        route = self.targets.get(node)
        check(route and (connection is None or route['connection'] == connection))
        members, _, realm = await self.remote.work(self.directory_info)
        check(realm == route['realm'] and node not in members.origins and route['gateway'] in members.origins)
        return await self.via(route['gateway'], actor, {'op': 'work', 'id': route['link'], 'target': node,
                              'action': action, 'body': body, 'connection': route['first'], 'via': route['via']})

    async def directory(self, node, actor):
        route = self.targets[node]
        catalog = await self.request(node, actor, 'catalog', {}, route['connection'])
        return {**catalog, 'connection_id': route['connection'], 'node_id': node, 'catalog_complete': True,
                'stale': False, 'catalog_controls_only': not route['management']}

    async def overview(self, actor):
        if not actor.grove:
            return []
        epoch = self.epoch
        rows = await self.remote.work(self.rows)
        if not rows:
            self.targets = {}
            return []
        members, _, realm = await self.remote.work(self.directory_info)
        local = set(members.origins) | {node for node, p in self.remote.manager.pairs.items() if p.enabled}
        statuses = {s['node_id']: s for s in self.remote.statuses()}
        targets = {}

        async def view(row):
            link, gateway = row['id'], row['gateway']
            other = wire.inspect_code(row['peer_code'], fresh=False)
            info = {'id': link, 'name': other['name'], 'realm': other['realm'], 'enabled': bool(row['enabled']),
                    'gateway': gateway, 'remote': other['node'], 'online': False, 'nodes': []}
            info['management'] = managed(row)
            if not row['enabled']:
                return info
            try:
                result = await self.via(gateway, actor, {'op': 'snapshot', 'id': link})
                prefix = [self.local] if gateway == self.local else statuses.get(gateway, {}).get('path') or [self.local, gateway]
                nodes = self.project(result, other, prefix, statuses.get(gateway, {}).get('rtt_ms'), link)
                check(not any(item['node_id'] in local or item['realm'] == members.realm_id for item in nodes))
                check(info['management'] or all(len(i['via']) == 1 for i in nodes))
                info.update(name=next(i['name'] for i in nodes if i['node_id'] == other['node']), online=True, nodes=nodes)
            except (PeerError, ValueError, TypeError, KeyError, IndexError, StopIteration, OSError, TimeoutError) as exc:
                info['reason'] = exc.code if isinstance(exc, PeerError) else 'INVALID_SNAPSHOT'
            return info

        groups = {}
        for row in rows:
            groups.setdefault(row['parent'], []).append(row)

        async def relationship(parent, paths):
            root = paths[0]
            gateways = list(dict.fromkeys(p['gateway'] for p in paths))
            ready = set()

            async def health(gateway):
                try:
                    async with asyncio.timeout(2):
                        result = await self.via(gateway, actor, {'op': 'access-health', 'id': parent})
                    ready.update(result['ready'])
                except (PeerError, OSError, TimeoutError, KeyError, TypeError):
                    pass

            if len(paths) > 1 and root['enabled']:
                await asyncio.gather(*(health(node) for node in gateways))
            # Stay on a working path. Reconnects must not move a live terminal back and forth.
            selected = self.preferred.get(parent)
            candidates = [p for p in paths if p['dialable'] and p['enabled']]
            if len(paths) > 1:
                # Never wait for a separate RPC timeout on every offline combination.
                candidates = [p for p in candidates if p['id'] in ready]
            candidates.sort(key=lambda p: (p['id'] not in ready, p['id'] != selected,
                                           p['gateway'] != self.local, p['id'] != parent))
            for path in candidates or [root]:
                info = await view(path)
                if info['online']:
                    self.preferred[parent] = path['id']
                    ready.add(path['id'])
                    break
                ready.discard(path['id'])
            info.update(parent=parent, origin=root['origin'], access_version=root['version'],
                        access_points=gateways, paths=[{'gateway': p['gateway'],
                        'remote': graft_access.endpoint(p['peer_code'])[0], 'online': p['id'] in ready,
                        'dialable': p['dialable']} for p in paths])
            return info

        views = await asyncio.gather(*(relationship(k, v) for k, v in groups.items()))
        candidates = [(v, i) for v in views for i in v.pop('nodes')]
        for v in views:
            v['nodes'] = []
        dials = {}
        # One deterministic route per node, with direct links preferred to longer alternatives.
        for row, item in sorted(candidates, key=lambda pair: (self.order(pair[1]), pair[0]['id'])):
            node, path, via = item['node_id'], item['path'], item['via']
            if node in targets:
                continue
            # Index selected path segments by both endpoints, even when a relay's
            # own preferred path differs from the one used to reach a child.
            for start, end, direction in zip(path, path[1:], item['path_directions']):
                if direction and end not in local:
                    reports = dials.setdefault(end, {})
                    previous = reports.get(start, direction)
                    if 'both' in (direction, previous):
                        reports[start] = 'both'
                    elif direction == previous:
                        reports[start] = direction
                    else:
                        reports[start] = None
            connection = via[0][1] if len(via) == 1 else token(via)
            targets[node] = {'link': row['id'], 'parent': row['parent'], 'gateway': row['gateway'], 'connection': connection,
                             'realm': realm, 'management': row['management'], 'via': via[1:], 'first': via[0][1]}
            row['nodes'].append({'node_id': node, 'status': 'online' if path else 'unreachable', 'enabled': True,
                'path': path, 'routed': True, 'direct': False, 'directory_ready': bool(path),
                'connection_id': connection, 'rtt_ms': item['rtt_ms'],
                'graft': {'id': row['parent'], 'name': item['name'], 'realm': item['realm'], 'depth': len(via),
                          'management': row['management'], 'profile': item['profile']}})
        for view in views:
            view['id'] = view.pop('parent')
            for peer in view['nodes']:
                reports = dials.get(peer['node_id'], {})
                if reports:
                    peer['graft']['dial_from'] = {k: v for k, v in reports.items() if v}
        if epoch != self.epoch:
            raise PeerError('BUSY', '嫁接状态已改变，正在刷新。')
        self.targets = targets
        return views

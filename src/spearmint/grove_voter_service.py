"""Automatic coordination and recovery of administrator-requested voter changes."""
import asyncio
import json
import logging
import sqlite3
from secrets import token_hex
import time
import zlib

from . import grove_replica_rotation as rotation

from cryptography.hazmat.primitives.serialization import Encoding

from . import grove_continuity, grove_governance, grove_voters as voters, mesh_enrollment, onboarding
from . import grove_identity_pool as pool, grove_password_session, grove_transition, grove_retirement, grove_split_links
from .peer.grove_service_admin import source_grant
from .peer.pairing import configured
from .peer.policy import require_pair
from .peer.protocol import PeerError
from .state import StateError

logger = logging.getLogger(__name__)


class VoterService:
    def __init__(self, state, remote, config):
        self.state, self.remote, self.config = state, remote, config
        self.lock = asyncio.Lock()
        self.replica_keys = {}
        self.missing_since = {}
        self.last_survey = 0
        self.term = 0
        self.wake = asyncio.Event()
        self.planner = grove_governance.Planner(self)
        self.retirement = grove_retirement.Retirement(self)

    def authorize_member(self, db, pair):
        if pair is None:
            return
        require_pair(db, pair)
        from .peer import quarantine
        if pair.legacy or quarantine.contains(db, pair.node_id) or not db.execute('SELECT 1 FROM grove_member WHERE node_id=? AND enabled=1', (pair.node_id,)).fetchone():
            raise PeerError('DENIED', 'Grove voter configuration requires an active member')

    def handle(self, pair, params):
        action = params.get('action')
        if action == 'replicas':
            return pool.handle(self, pair, params)
        if action == 'retirement':
            return self.retirement.handle(pair, params)
        if action == 'transition':
            try:
                return grove_transition.handle(self, pair, params)
            except (KeyError, TypeError, ValueError, zlib.error) as exc:
                raise PeerError('INVALID_REQUEST', '分裂计划无效，请重新预检。') from exc
            except (StateError, sqlite3.Error) as exc:
                raise PeerError('CONFLICT', '本机未能完成分裂事务，请检查本机状态和存储。') from exc
        fields = {'history': {'action'}, 'ready': {'action', 'identity'},
                  'login-capability': {'action', 'identity'},
                  'prepare': {'action', 'identity', 'previous', 'version', 'term'},
                  'accept': {'action', 'identity', 'proposal', 'term', 'bootstrap'},
                  'apply': {'action', 'history'}}
        allowed = fields.get(action)
        if action == 'history' and 'known' in params:
            allowed = {'action', 'known'}
        if action not in fields or params.keys() != allowed:
            raise PeerError('INVALID_REQUEST', 'Invalid Grove voter configuration request')
        survey = (action == 'history' and isinstance(params.get('known'), dict)
                  and params['known'].get('survey') == grove_governance.SURVEY)
        with self.state.connect(read_only=True) as db:
            if survey:
                db.execute('BEGIN')
            self.authorize_member(db, pair)
            if action == 'login-capability':
                db.execute('BEGIN')
                revision = voters.authorize(self.state, db, params['identity'], pair)
                return {'verifier': grove_password_session.has_verifier(db, revision)}
            if action == 'history':
                if survey:
                    # Older peers simply return history to this optional query.
                    from .peer.grove_service_admin import require_member
                    if pair:
                        require_member(db, self.remote.local_id, pair, transport=True)
                    manager = self.remote.manager
                    direct = [node for node, link in manager.neighbors.copy().items()
                              if link.pair.enabled and not link.pair.legacy and link.session.heartbeat_current()]
                    return {'survey': grove_governance.local_report(self, db, direct, manager.relay_enabled,
                                                                  params['known'].get('split_admin'))}
                current = grove_continuity.read_anchor(db)
                known = {'version': current[1].get('_version', 0), 'configuration': voters.current_id(current[1])} if current else None
                requested = dict(params['known']) if isinstance(params.get('known'), dict) else {}
                version = requested.pop('replicas', None)
                log = rotation.history(db) if current else {}
                return {'history': None if known is not None and requested == known else voters.history(db),
                        **({'replicas': voters.pack(log)} if log and rotation.version(log) != version else {}),
                        'bootstrap': voters.base_policy(self.state)}
        if action == 'ready':
            return {'ready': voters.readiness(self.state, self.config, params['identity'], pair)}
        if action == 'prepare':
            return voters.prepare(self.state, params['identity'], params['previous'], params['version'], params['term'], pair)
        if action == 'accept':
            identity, proposal = params['identity'], params['proposal']
            vote = voters.accept(self.state, identity, proposal, params['term'], params['bootstrap'], pair)
            # accept() has verified the caller against the old roster. Only a
            # member of the proposed roster can endorse the same login there.
            request = grove_password_session.successor(identity, proposal)
            if request and any(v['node_id'] == self.remote.local_id for v in proposal['policy']['voters']):
                return {'vote': vote, 'login_vote': grove_password_session.ballot(self.state, request)}
            return {'vote': vote}
        changed = voters.apply(self.state, params['history'], pair.node_id if pair else self.remote.local_id)
        if changed:
            self.remote.grove_sync_requested.set()
        return {'applied': True}

    async def rpc(self, node, params):
        if node == self.remote.local_id:
            if params.get('action') == grove_split_links.ACTION:
                return await grove_split_links.receive(self, None, params)
            return await self.remote.work(self.handle, None, params)
        return await self.remote.call(node, voters.METHOD, params, diagnostic=True)

    async def gather(self, nodes, params):
        async def one(node):
            try:
                return node, await self.rpc(node, params)
            except (PeerError, ValueError, OSError, TimeoutError):
                return node, None
        return dict(await asyncio.gather(*(one(node) for node in sorted(set(nodes)))))

    def install_bootstrap(self, core):
        path = self.state.directory / mesh_enrollment.POLICY_FILE
        if path.exists():
            return
        with self.state.connect(read_only=True) as db:
            current = grove_continuity.read_anchor(db)
            profile = db.execute('SELECT * FROM mesh_profile').fetchone()
            if current is None or profile is None:
                return
            anchor = current[1]
            policy = mesh_enrollment.read_policy({'policy': core, 'bind_ip': profile['bind_ip'], 'trusted_proxy': False})
            if (set(anchor.get('_base_voters', anchor['voters'])) != policy.voters.keys()
                    or policy.mesh != profile['mesh_id'] or policy.realm != anchor['realm_id']):
                raise PeerError('CONFLICT', 'Grove voter bootstrap does not match this Mesh')
            for entry in policy.core['voters']:
                member = db.execute('SELECT origin FROM grove_member WHERE node_id=? AND enabled=1', (entry['node_id'],)).fetchone()
                pair = configured(db, entry['node_id'])
                if member is None or member['origin'] != entry['origin'] or (pair and pair.fingerprint != mesh_enrollment.fingerprint(policy.voters[entry['node_id']].leaf)):
                    raise PeerError('CONFLICT', 'Grove voter bootstrap does not match the known members')
        onboarding.write_private(path, json.dumps({'policy': core, 'bind_ip': profile['bind_ip'], 'trusted_proxy': False}).encode())

    async def synchronize(self):
        with self.state.connect(read_only=True) as db:
            current = grove_continuity.read_anchor(db)
            if current is None:
                return
            nodes = [row[0] for row in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')]
            known = {'version': current[1].get('_version', 0), 'configuration': voters.current_id(current[1])}
            if log := rotation.history(db):
                known['replicas'] = rotation.version(log)
        replies = await self.gather([node for node in nodes if node != self.remote.local_id], {'action': 'history', 'known': known})
        rotation.observe(self, nodes, replies)
        synced = set()
        for node, reply in replies.items():
            if reply is None:
                continue
            try:
                await self.remote.work(self.install_bootstrap, reply['bootstrap'])
                if reply['history']:
                    await self.remote.work(voters.apply, self.state, reply['history'], node)
                if reply.get('replicas') and isinstance(reply['replicas'], str) and reply['replicas'] not in synced:
                    await self.remote.work(rotation.synchronize, self, reply['replicas'])
                    synced.add(reply['replicas'])
            except (PeerError, ValueError, OSError, KeyError, zlib.error) as error:
                logger.debug('Grove voter history is waiting: %s', error)

    def enqueue(self, node, desired, identity, request_id=None, expected=None, *, recovering=False):
        if type(desired) is not bool or not isinstance(node, str) or not voters.NODE_ID.fullmatch(node):
            raise PeerError('INVALID_REQUEST', 'Invalid Grove voter selection')
        request_id = request_id or token_hex(16)
        with self.state.connect(write=True) as db:
            revision = voters.authorize(self.state, db, identity, None, fresh=not recovering)
            old = voters.local_state(db)['jobs'].get(request_id)
            if old:
                if (old['node_id'] != node or bool(old['desired']) != desired or json.loads(old['identity']) != identity
                        or not recovering and old.get('expected') != expected):
                    raise PeerError('CONFLICT', '此请求已用于另一项投票名单变更。')
                return request_id
            current = grove_continuity.read_anchor(db)
            if expected and (not current or voters.current_id(current[1]) != expected):
                raise PeerError('CONFLICT', '投票名单已变更，请刷新后重新选择。')
            removing = not desired and current and node in current[1]['voters']
            if not removing and not db.execute('SELECT 1 FROM grove_member WHERE node_id=? AND enabled=1', (node,)).fetchone():
                raise PeerError('NOT_FOUND', '此节点尚未完成 Grove 入网。')
            pending = [row for row in voters.local_state(db)['jobs'].values() if row['status'] == 'pending']
            for row in pending:
                if (row['node_id'] == node and bool(row['desired']) == desired and json.loads(row['identity']) == identity
                        and (row.get('expected') == expected or recovering and not row.get('expected'))):
                    return row['id']
            if len(pending) >= 32:
                raise PeerError('BUSY', '已有多项投票资格调整正在等待处理，请稍后重试。')
            voters.put_job(db, {'id': request_id, 'node_id': node, 'desired': int(desired), 'identity': json.dumps(identity),
                **({'expected': expected} if expected else {}),
                'status': 'pending', 'reason': '正在等待同步并收集多数确认。', 'updated_at': int(time.time())})
            from .state import audit
            audit(db, revision[1], 'local', 'grove.voter_requested', node, reason='promote' if desired else 'demote')
        self.wake.set()
        return request_id

    async def request(self, actor, node, desired, request_id=None, expected=None):
        identity = await self.remote.work(source_grant, self.state, self.remote.local_id, None, actor, 'voters')
        request_id = await self.remote.work(self.enqueue, node, desired, identity, request_id, expected)
        return {'id': request_id, 'status': 'pending'}

    def outcome(self, job_id, status, reason=None):
        with self.state.connect(write=True) as db:
            row = voters.local_state(db)['jobs'].get(job_id)
            if row:
                voters.put_job(db, {**row, 'status': status, 'reason': reason, 'updated_at': int(time.time())})

    async def check_next_login(self, anchor, proposed, identity):
        """A carried session alone cannot prove that a fresh password login will work."""
        if not isinstance(identity, dict) or 'login_votes' not in identity:
            return
        with self.state.connect(read_only=True) as db:
            revision = voters.authorize(self.state, db, identity, None, fresh=False)
            context = pool.for_account(db, anchor, revision[1])
        reports = await self.gather(proposed.union(context['_identity_nodes']),
                                    {'action': 'login-capability', 'identity': identity})
        available = {n for n, r in reports.items() if isinstance(r, dict) and type(r.get('verifier')) is bool}
        verified = {n for n in available if reports[n]['verifier']}
        if not grove_password_session.enough_checks(context, verified):
            raise PeerError('GROVE_LOGIN_QUORUM', '账号校验副本暂未达到多数，请等待副本恢复。')
        if len(proposed & available) <= len(proposed) // 2:
            raise PeerError('GROVE_LOGIN_QUORUM', '新投票名单暂未达到管理授权所需的多数。')

    async def change(self, node, desired, identity, expected=None):
        async with self.lock:
            await self.synchronize()
            current = await self.remote.work(grove_continuity.local_anchor, self.state)
            if current is None:
                raise PeerError('CONFLICT', '此 Grove 尚未启用多数成员授权。')
            envelope, anchor = current
            if (node in anchor['voters']) == desired:
                return await self.distribute_current(anchor)
            if expected and expected != voters.current_id(anchor):
                raise PeerError('GROVE_VOTER_STALE', '投票名单已变更，本次调整未执行。请刷新后重新选择。')
            minimum = min(voters.MIN_VOTERS, len(anchor['voters']))
            if not minimum <= len(anchor['voters']) + (1 if desired else -1) <= voters.MAX_VOTERS:
                raise PeerError('GROVE_VOTER_LIMIT', f'投票节点数量须在 {voters.MIN_VOTERS} 至 {voters.MAX_VOTERS} 台之间。')
            with self.state.connect(read_only=True) as db:
                revision = voters.authorize(self.state, db, identity, None, fresh=False)
                history = voters.rows(db)
                bootstrap = history[0]['bootstrap'] if history else voters.base_policy(self.state)
                snapshot = voters.checkpoint(self.state, db)
                prior_ballot = voters.ballot_for(db, anchor.get('_version', 0) + 1)
            prior_counter = json.loads(prior_ballot['promised'])[0] if prior_ballot else 0
            self.term = max(self.term, prior_counter) + 1
            term = [self.term, self.remote.local_id]
            previous = voters.current_id(anchor)
            prepared = await self.gather(anchor['voters'], {'action': 'prepare', 'identity': identity,
                'previous': previous, 'version': anchor.get('_version', 0) + 1, 'term': term})
            granted = [reply for reply in prepared.values() if reply and reply.get('granted')]
            self.term = max([self.term] + [reply['promised'][0] for reply in prepared.values() if reply])
            if len(granted) <= len(anchor['voters']) // 2:
                raise PeerError('GROVE_QUORUM_REQUIRED', '正在等待现有投票成员的多数确认；请先通过群组更新升级投票节点。')
            accepted = [reply for reply in granted if reply.get('accepted_term')]
            if accepted:
                proposal = max(accepted, key=lambda reply: reply['accepted_term'])['proposal']
            else:
                ready, entry = None, None
                policy = mesh_enrollment.load_policy(self.state)
                if desired:
                    try:
                        result = await self.rpc(node, {'action': 'ready', 'identity': identity})
                    except PeerError as error:
                        raise PeerError('GROVE_VOTER_NOT_READY', '目标节点正在等待权限同步或尚未升级到支持投票变更的版本。') from error
                    ready = result['ready']
                    _, raw = voters.verified_node(voters.READY_KIND, ready)
                    entry = raw['entry']
                    voters.verify_ready(ready, node, previous, snapshot, entry)
                entries = [item for item in policy.core['voters'] if item['node_id'] != node]
                if entry:
                    entries.append(entry)
                entries.sort(key=lambda item: item['node_id'])
                await self.check_next_login(anchor, {item['node_id'] for item in entries}, identity)
                active_ca = {item['ca'] for item in entries}
                retired = sorted({root.public_bytes(Encoding.PEM).decode() for root in policy.roots[1:]} - active_ca)
                core = {**policy.core, 'voters': entries, 'retired_ca': retired}
                proposal = {'version': anchor.get('_version', 0) + 1, 'previous': previous, 'policy': core,
                    'checkpoint': snapshot, 'identity': revision, 'target': node, 'ready': ready}
            new = [entry['node_id'] for entry in proposal['policy']['voters']]
            results = await self.gather(set(anchor['voters']) | set(new), {'action': 'accept', 'identity': identity,
                'proposal': proposal, 'term': term, 'bootstrap': bootstrap})
            certificate = {'proposal': proposal, 'term': term, 'votes': [r['vote'] for r in results.values() if r and 'vote' in r]}
            voters.validate_votes(certificate, anchor['voters'], new)
            chain = {'bootstrap': bootstrap, 'changes': [row['certificate'] for row in history] + [certificate]}
            encoded = voters.pack(chain)
            request = grove_password_session.successor(identity, proposal)
            if request and request['source'] == self.remote.local_id:
                votes = [reply['login_vote'] for voter, reply in results.items()
                         if voter in new and reply and 'login_vote' in reply]
                try:
                    await self.remote.work(grove_password_session.stage_successor, self.state, identity, request, new, votes)
                except (OSError, ValueError, PeerError, sqlite3.Error):
                    # A committed roster still has to propagate after logout or a cache failure.
                    logger.warning('Could not carry the initiating login to the new voter roster')
            with self.state.connect(read_only=True) as db:
                all_nodes = [row[0] for row in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')]
            applied = await self.gather(all_nodes, {'action': 'apply', 'history': encoded})
            confirmed = {node for node, reply in applied.items() if reply and reply.get('applied')}
            if (len(confirmed & set(anchor['voters'])) <= len(anchor['voters']) // 2
                    or len(confirmed & set(new)) <= len(new) // 2):
                raise PeerError('GROVE_QUORUM_REQUIRED', '投票变更已获确认，正在等待新旧多数成员保存名单。')
            self.remote.grove_sync_requested.set()
            # If recovery finished another accepted change, retain this request
            # and retry it at the next version rather than replacing that value.
            return proposal['target'] == node and (node in new) == desired

    async def distribute_current(self, anchor):
        with self.state.connect(read_only=True) as db:
            records = voters.rows(db)
            encoded = voters.history(db)
            nodes = [row[0] for row in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')]
        if not records:
            return True
        results = await self.gather(nodes, {'action': 'apply', 'history': encoded})
        saved = {node for node, result in results.items() if result and result.get('applied')}
        last = records[-1]['certificate']['proposal']
        old = anchor['_contexts'][last['previous']]['voters']
        new = anchor['voters']
        return len(saved & set(old)) > len(old) // 2 and len(saved & set(new)) > len(new) // 2

    def recover_request(self):
        """Any accepting member can resume a change after its sponsor leaves."""
        with self.state.connect(read_only=True) as db:
            current = grove_continuity.read_anchor(db)
            if current is None:
                return
            row = voters.ballot_for(db, current[1].get('_version', 0) + 1)
        if row and row['proposal'] is not None:
            proposal = json.loads(row['proposal'])
            desired = proposal['target'] in {item['node_id'] for item in proposal['policy']['voters']}
            self.enqueue(proposal['target'], desired, proposal['identity'], voters.digest(proposal)[:32],
                         expected=proposal['previous'], recovering=True)

    async def run(self):
        next_repair = 0
        while True:
            self.wake.clear()
            try:
                pending = await self.remote.work(grove_transition.tick, self.state)
                if pending:
                    grove_split_links.protect_cutover(self.remote.manager, pending)
                if pending and pending['source'] == self.remote.local_id:
                    await self.gather(set(pending.get('local_nodes', pending['nodes'])) - {pending['source']}, {
                        'action': 'transition', 'phase': 'commit', 'proof': pending['decision']})
                await self.synchronize()
                await self.remote.work(self.recover_request)
                if time.monotonic() >= next_repair:
                    next_repair = time.monotonic() + 60
                    try:
                        await pool.repair(self)
                        await rotation.maintain(self)
                    except (PeerError, StateError, sqlite3.Error, OSError, ValueError, TypeError, KeyError):
                        logger.debug('Login replica repair deferred')
                with self.state.connect(read_only=True) as db:
                    jobs = sorted((row for row in voters.local_state(db)['jobs'].values() if row['status'] == 'pending'), key=lambda row: row['updated_at'])[:4]
                for job in jobs:
                    try:
                        completed = await self.change(job['node_id'], bool(job['desired']), json.loads(job['identity']),
                                                      job.get('expected'))
                        if completed:
                            await self.remote.work(self.outcome, job['id'], 'succeeded')
                    except PeerError as error:
                        status = 'failed' if error.code in {'DENIED', 'GROVE_VOTER_LIMIT', 'GROVE_VOTER_STALE',
                                                           'GROVE_LOGIN_QUORUM'} else 'pending'
                        await self.remote.work(self.outcome, job['id'], status, str(error))
                    except (ValueError, OSError, KeyError) as error:
                        logger.debug('Grove voter request is waiting: %s', error)
                        await self.remote.work(self.outcome, job['id'], 'pending', '正在等待 Grove 同步恢复。')
            except (PeerError, OSError, ValueError, sqlite3.Error, StateError) as error:
                logger.debug('Grove voter synchronization is waiting: %s', error)
            try:
                await asyncio.wait_for(self.wake.wait(), timeout=15)
            except TimeoutError:
                pass

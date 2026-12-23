"""Coordinated retirement. No path, shell command or file deletion in the wire protocol."""
import asyncio
import json
import math
import re
import sqlite3
import threading
import time
from contextlib import nullcontext
from secrets import token_hex

from . import (auth, frp_runtime, grove_accounts, grove_continuity, grove_founding, grove_login,
               grove_metadata, grove_transition, grove_voters as voters, service_handoff)
from .catalog import Service
from .grove_founding import check
from . import grove_identity_pool as pool
from .peer.grove_service_admin import source_grant
from .peer.protocol import PeerError
from .state import StateError, audit

APPROVAL = 'retirement-mfa'
READY = 'retirement-ready'
RECEIPT = 'retirement-receipt'
COOLING = 60
WINDOW = 45
FROZEN = 'retired'
ALL = 'all'
UNINSTALL = 'uninstall-panel-v1'


def retired(state):
    if state.retirement_history.exists():
        return True
    if not state.database.exists():
        return False
    with state.connect(read_only=True) as db:
        return bool(db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='grove_realm'").fetchone()
                    and db.execute('SELECT 1 FROM grove_realm WHERE frozen=?', (FROZEN,)).fetchone())


def scope(state, db, target, source, actor):
    check(grove_continuity.read_anchor(db), '此 Grove 尚未启用投票，无法执行退役。')
    voters.require_unlocked(db)
    grove_accounts.require_no_accepted_changes(db)
    check(not any(job['status'] == 'pending' for job in voters.jobs(db)), '投票名单正在变更。')
    realm, origins, users = grove_founding.directory(db)
    current = grove_continuity.read_anchor(db)[1]
    roster = sorted(current['voters'])
    check(roster and set(roster) <= origins.keys() and source in origins and state.identity()[0] in origins)
    check(any(u['id'] == actor and u['role'] == 'node_admin' for u in users))
    if target != ALL:
        check(target != source, '请从另一台成员面板发起本节点退役。')
        check(target in origins, '目标节点已离开当前 Grove。')
        check(target not in roster, '请先移交目标的投票资格，再单独退役。')
        check(grove_continuity.admitted(db, current, target), '此成员尚未确认入组。')
    validators = pool.place(pool.rotation.effective(db, current), actor, origins)
    return dict(realm=realm['id'], name=realm['name'], source=source, actor=actor, target=target, cleanup=UNINSTALL,
                members=sorted(origins), voters=roster, validators=validators, configuration=voters.current_id(current),
                checkpoint=voters.digest(voters.checkpoint(state, db)))


def inventory(state, db, selected):
    from .service_deployment import FINAL
    from .grove_updates import TERMINAL

    services = [Service.from_row(row) for row in db.execute('SELECT * FROM service ORDER BY id')]
    blockers = []
    handoffs = []
    if (db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='grove_service_group_run'").fetchone()
            and db.execute("SELECT 1 FROM grove_service_group_run WHERE json_extract(job,'$.status')='running'").fetchone()):
        blockers.append('有正在执行的服务组任务')
    if selected:
        from .retirement_cleanup import panel_files
        try:
            panel_files(state)
        except (OSError, StateError):
            blockers.append('面板目录包含链接、异常文件或已有退役归档，请先在本机核对')
        for item in services:
            if service_handoff.kind(item) != 'independent':
                handoffs.append({'name': item.name, 'id': item.id})
        if handoffs:
            blockers.append('服务仍依赖面板，请先转为系统托管或取消登记')
        if db.execute("SELECT 1 FROM operation WHERE status IN ('queued','running')").fetchone():
            blockers.append('有未完成的服务操作')
        if db.execute('SELECT 1 FROM frp_exposure WHERE status IN (?,?,?)', frp_runtime.ACTIVE).fetchone():
            blockers.append('有活动的公网映射')
        for file in (state.directory / 'service-deployments').glob('*.json'):
            if json.loads(file.read_bytes()).get('status') not in FINAL:
                blockers.append('有未完成的服务部署')
                break
    update = state.directory / 'grove-updates' / 'local.json'
    if update.exists() and json.loads(update.read_bytes()).get('status') not in TERMINAL:
        blockers.append('面板正在更新')
    stamp = voters.digest([(s.id, s.version, s.managed) for s in services])
    return {'stamp': stamp, 'services': len(services), 'blockers': blockers, 'handoffs': handoffs}


def verify_votes(kind, proofs, digest, eligible, required):
    check(isinstance(proofs, dict) and required <= len(proofs) <= len(eligible), '缺少必要的签名回执。')
    for node, proof in proofs.items():
        signer, data = voters.verified_node(kind, proof)
        check(node in eligible and signer == node and data['plan'] == digest, '回执与当前退役计划不匹配。')


def authenticate(state, payload, plan, pair):
    """A fresh password + single-use TOTP, checked independently by assigned password replicas only."""
    password, code = payload['password'], payload['code']
    check(isinstance(password, str) and 0 < len(password) <= 256
          and isinstance(code, str) and re.fullmatch('[0-9]{6}', code))
    with state.connect(read_only=True) as db:
        row = db.execute('SELECT username FROM grove_login_verifier WHERE user_id=?', (plan['actor'],)).fetchone()
        check(row, '此校验节点无法验证该管理员。')
        login = row['username']
    try:
        with grove_login.verified_password(state, login, password, code, plan['source']) as (db, user, mfa):
            if mfa and user and user['user_id'] == plan['actor'] and user['effective_role'] == 'node_admin':
                check(voters.authorize(state, db, payload['identity'], pair)[1] == plan['actor'])
                db.execute('DELETE FROM login_attempt WHERE address=? AND account_key=?',
                           (plan['source'], auth.digest(login)))
                return grove_transition.sign(state, APPROVAL, {'plan': voters.digest(plan)})
    except auth.LoginLimited as exc:
        raise PeerError('BUSY', '验证请求过多，请稍后重试。') from exc
    raise PeerError('DENIED', '密码或动态验证码未通过。')


class Retirement:
    """Reservations and cooldowns are process-local. A restart vetoes a pending plan."""
    def __init__(self, service):
        self.service = service
        self.local = service.remote.local_id
        self.state = service.state
        self.guard = threading.RLock()
        self.job = None
        self.last = {'phase': 'idle'}
        self.task = None
        self.closed = threading.Event()

    def status(self):
        with self.guard:
            if self.job:
                remaining = self.job['until'] - time.monotonic()
                if remaining > -WINDOW:
                    plan = self.job['plan']
                    return {'phase': 'cooling' if remaining > 0 else 'checking', 'id': plan['id'],
                            'remaining': max(0, math.ceil(remaining)), 'name': plan['name'],
                            'target': plan['target'], 'source': plan['source']}
                self.last = {'phase': 'expired'}
                self.job = None
            return self.last

    def handle(self, pair, payload):
        try:
            with self.guard:
                self.status()
                return self.receive(pair, payload)
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            raise PeerError('INVALID_REQUEST', '退役请求格式无效。') from exc
        except (OSError, StateError, sqlite3.Error) as exc:
            raise PeerError('CONFLICT', '本机状态暂时无法核对。') from exc

    def receive(self, pair, p):
        state, local = self.state, self.local
        origin = pair.node_id if pair else local
        phase = p['phase']
        check(phase in ('inspect', 'verify', 'prepare', 'cancel', 'ready', 'commit'))
        check(not self.closed.is_set())
        write = phase in ('prepare', 'commit', 'cancel', 'ready')
        lock = state.lock('maintenance.lock', exclusive_now=True) if phase == 'commit' else nullcontext()
        with lock, state.connect(write=write, read_only=not write) as db:
            if not write:
                db.execute('BEGIN')
            self.service.authorize_member(db, pair)
            actor = voters.authorize(state, db, p['identity'], pair)[1]
            if phase == 'cancel':
                if self.job and self.job['plan']['id'] == p['id']:
                    check(not self.job.get('ready'), '已进入最终确认阶段。')
                    self.job = None
                    self.last = {'phase': 'cancelled', 'id': p['id']}
                    audit(db, actor, origin, 'grove.retirement_cancelled', p['id'])
                return {'cancelled': True}
            target = p['target']
            context = scope(state, db, target, origin, actor)
            selected = target in (ALL, local)
            info = inventory(state, db, selected)
            if phase == 'inspect':
                check(not self.job, '已有退役计划。')
                verifier = db.execute('SELECT 1 FROM grove_login_verifier WHERE user_id=?', (actor,)).fetchone()
                return {**info, 'scope': voters.digest(context), 'can_verify': bool(
                    local in context['validators'] and verifier and not grove_accounts.device_key(db, actor))}
            plan = p['plan']
            check(set(plan) == {*context, 'stamps', 'id', 'issued'} and all(plan[k] == v for k, v in context.items()))
            check(set(plan['stamps']) == set(context['members']) and plan['stamps'][local] == info['stamp']
                  and not info['blockers'], '节点状态发生变化，请重新核对。')
            check(re.fullmatch('[a-f0-9]{32}', plan['id']) and type(plan['issued']) is int)
            digest = voters.digest(plan)
            if phase in ('verify', 'prepare'):
                check(not self.job and -5 <= time.time() - plan['issued'] <= 30, '已有任务或验证已过期。')
                if phase == 'verify':
                    check(local in context['validators'] and p['confirmation'] == context['name'])
                else:
                    roster = context['validators']
                    verify_votes(APPROVAL, p['votes'], digest, roster, len(roster) // 2 + 1)
                    sealed = None if target == ALL else pool.stage(self.service, db, 'retire', plan, p['replicas'])
                    # Preserve only consumed identifiers for the short validity window.
                    # Replaying a signed prepare after cancellation or restart must fail.
                    saved = voters.local_state(db)
                    recent = {key: issued for key, issued in saved.get('retirement_recent', {}).items()
                              if issued + 30 >= time.time()}
                    check(plan['id'] not in recent, '此计划已使用，请重新核对。')
                    saved['retirement_recent'] = {**recent, plan['id']: plan['issued']}
                    voters.save_local_state(db, saved)
                    audit(db, actor, origin, 'grove.retirement_prepared', plan['id'])
            else:
                check(self.job and self.job['digest'] == digest and time.monotonic() >= self.job['until'],
                      '倒计时尚未结束或退役已撤销。')
                if phase == 'ready':
                    rotations = {} if target == ALL else pool.rotation.ready(state, db, plan)
                    self.job['ready'] = True
                    return grove_transition.sign(state, READY, {'plan': digest, 'rotations': rotations})
                check(self.job.get('ready'))
                verify_votes(READY, p['proofs'], digest, context['members'], len(context['members']))
                if target != ALL:
                    pool.rotation.finalize(state, db, plan, p['proofs'])
                receipt = self.apply(db, plan, digest, p.get('departure'))
        if phase == 'verify':
            return authenticate(state, p, plan, pair)
        if phase == 'prepare':
            self.job = {'plan': plan, 'digest': digest, 'sealed': sealed, 'until': time.monotonic() + COOLING}
            self.last = {'phase': 'idle'}
            return {'prepared': digest}
        self.job = None
        self.last = {'phase': 'done', 'id': plan['id'], 'target': target}
        if selected:
            self.closed.set()
        return receipt

    def apply(self, db, plan, digest, departure):
        target, state = plan['target'], self.state
        if target != ALL:
            if target == self.local:
                departure = grove_metadata.departure(state, coordinated=True)
            else:
                pool.install(state, db, pool.staged(state, digest, self.job['sealed']), replace=True)
            check(grove_metadata.store_departure(db, plan['realm'], departure, coordinated=True) == target)
        if target in (ALL, self.local):
            # Finalization is local, after the last RPC and graceful panel shutdown.
            db.execute('UPDATE grove_realm SET frozen=?', (FROZEN,))
            db.execute('UPDATE peer SET enabled=0')
            db.execute('DELETE FROM session')
        signed = grove_transition.sign(state, RECEIPT, {'plan': digest, 'id': plan['id'],
                                       'target': target, 'at': int(time.time()), 'realm': plan['realm'],
                                       'cleanup': plan['cleanup']})
        saved = voters.local_state(db)
        saved['last_retirement'] = signed
        voters.save_local_state(db, saved)
        audit(db, plan['actor'], plan['source'], 'grove.retirement_committed', plan['id'])
        return {'receipt': signed, 'departure': departure}

    def inspect_scope(self, target, identity):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            actor = voters.authorize(self.state, db, identity, None)[1]
            return scope(self.state, db, target, self.local, actor)

    async def preview(self, target, identity):
        context = await self.service.remote.work(self.inspect_scope, target, identity)
        replies = await self.service.gather(context['members'], {
            'action': 'retirement', 'phase': 'inspect', 'identity': identity, 'target': target})
        stamps, rows = {}, []
        for node, info in replies.items():
            if not info or info.get('scope') != voters.digest(context):
                info = {'services': None, 'blockers': ['离线、版本不支持或目录未同步']}
            else:
                stamps[node] = info['stamp']
            rows.append(dict(node=node, voting=node in context['voters'], services=info['services'],
                             handoffs=info.get('handoffs', []),
                             selected=target in (ALL, node), blockers=info['blockers']))
        plan = dict(context, stamps=stamps)
        required = len(context['validators']) // 2 + 1
        available = sum(bool((replies[n] or {}).get('can_verify')) for n in context['validators'])
        check(available >= required or any(row['blockers'] for row in rows),
              '可核对当前账号密码的校验节点未达多数，请使用已启用动态验证码的 Grove 管理员账号。')
        return dict(name=context['name'], target=target, rows=rows, review=voters.digest(plan),
                    passed=not any(r['blockers'] for r in rows)), plan

    async def begin(self, identity, body):
        check(body.get('cleanup') == UNINSTALL, '请刷新页面，核对本次卸载范围。')
        check(not self.job and not (self.task and not self.task.done()), '已有退役任务。')
        report, plan = await self.preview(body['target'], identity)
        check(report['passed'] and report['review'] == body['review'], '清单已变化或有阻止项，请重新核对。')
        check(body['confirmation'] == plan['name'], '请输入完整的 Grove 名称。')
        plan.update(id=token_hex(16), issued=int(time.time()))
        base = dict(action='retirement', identity=identity, target=plan['target'], plan=plan)
        # Only assigned password replicas with a matching scope may see an authentication challenge.
        votes = await self.service.gather(plan['validators'], {
            **base, 'phase': 'verify', 'confirmation': body['confirmation'],
            'password': body['password'], 'code': body['code']})
        votes = {n: v for n, v in votes.items() if v}
        check(len(votes) > len(plan['validators']) // 2, '登录校验未达到多数。请核对管理员密码和未使用的动态验证码。')
        digest = voters.digest(plan)
        verify_votes(APPROVAL, votes, digest, plan['validators'], len(plan['validators']) // 2 + 1)
        try:
            params = {**base, 'phase': 'prepare', 'votes': votes}
            if plan['target'] == ALL:
                replies = await self.service.gather(plan['members'], params)
            else:
                packages = await pool.packages(self.service, plan['members'], 'retire', plan=plan,
                                               identity=identity, votes=votes)
                replies = await pool.deliver(self.service, packages, params)
            check(all(r == {'prepared': digest} for r in replies.values()), '有节点未能进入倒计时，计划已中止。')
        except BaseException:
            await self.cancel(identity, plan)
            raise
        return plan

    async def cancel(self, identity, plan):
        replies = await self.service.gather(plan['members'], {'action': 'retirement', 'phase': 'cancel',
                                              'identity': identity, 'id': plan['id']})
        check(replies[self.local], '本机未能撤销，请核对当前阶段。')
        return self.status()

    async def finish(self, identity, plan):
        members = set(plan['members'])
        digest = voters.digest(plan)
        base = dict(action='retirement', target=plan['target'], identity=identity, plan=plan)
        proofs = await self.service.gather(members, {**base, 'phase': 'ready'})
        check(all(proofs.values()), '未能重新确认全部成员，退役已中止。')
        verify_votes(READY, proofs, digest, members, len(members))
        with self.guard:
            check(self.job and self.job['digest'] == digest and self.job.get('ready'))
            self.job['committing'] = True
        command = {**base, 'phase': 'commit', 'proofs': proofs}
        target = plan['target']
        remaining = members - {self.local}
        if target != ALL:
            # Only the member itself can issue its departure.
            reply = await self.service.rpc(target, command)
            verify_votes(RECEIPT, {target: reply['receipt']}, digest, [target], 1)
            command['departure'] = reply['departure']
            remaining.remove(target)
        replies = await self.service.gather(remaining, command)
        missing = []
        for node, reply in replies.items():
            try:
                verify_votes(RECEIPT, {node: (reply or {})['receipt']}, digest, [node], 1)
            except (KeyError, TypeError, PeerError, ValueError):
                missing.append(node)
        # Keep the coordinating panel reachable if a full closure could not be confirmed.
        if not missing or target != ALL:
            await self.service.rpc(self.local, command)
        if missing:
            with self.guard:
                self.job = None
                self.last = {'phase': 'unconfirmed', 'id': plan['id'], 'missing': sorted(missing)}
        return self.status()

    async def countdown(self, plan, actor, identity):
        try:
            await asyncio.sleep(COOLING)
            async with self.service.lock:
                if self.status().get('id') != plan['id'] or not self.job:
                    return
                identity = await self.grant(actor)
                await self.finish(identity, plan)
        except (PeerError, StateError, ValueError, KeyError, TypeError, OSError, sqlite3.Error, TimeoutError):
            with self.guard:
                if not self.job or self.job['plan']['id'] != plan['id']:
                    return
                phase = 'unconfirmed' if self.job.get('committing') else 'aborted'
                self.job = None
                self.last = {'phase': phase, 'id': plan['id']}
            if phase == 'aborted':
                # Other reservations expire on their own if the source is no longer authorized.
                await self.service.gather(set(plan['members']) - {self.local},
                    {'action': 'retirement', 'phase': 'cancel', 'identity': identity, 'id': plan['id']})

    async def grant(self, actor):
        return await self.service.remote.work(source_grant, self.state, self.local, None, actor, 'voters')

    async def request(self, action, actor, body):
        check(actor.grove and actor.role == 'node_admin', '请用 Grove 管理员账号操作。')
        identity = await self.grant(actor)
        if action == 'cancel':
            with self.guard:
                job = self.job
                check(job and self.status()['phase'] == 'cooling' and body.get('id') == job['plan']['id'],
                      '已过撤销期限或任务已结束。')
            return await self.cancel(identity, job['plan'])
        check(isinstance(body.get('target'), str) and len(body['target']) <= 80)
        async with self.service.lock:
            if action == 'preview':
                return (await self.preview(body['target'], identity))[0]
            check(action == 'begin' and set(body) == {'target', 'review', 'confirmation', 'password', 'code', 'cleanup'}
                  and all(isinstance(v, str) for v in body.values()))
            plan = await self.begin(identity, body)
            self.task = asyncio.create_task(self.countdown(plan, actor, identity))
            return self.status()

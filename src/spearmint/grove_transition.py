"""All members dry-run one cutover before the coordinator can release it."""
import asyncio
from contextlib import closing
import os
import secrets
import sqlite3
import time
import zlib

from pydantic import BaseModel, ConfigDict, Field

from . import (grove, grove_accounts, grove_continuity, grove_founding as founding,
               grove_governance as governance, grove_voters as voters)
from .grove_founding import check
from . import grove_identity_pool as pool
from .peer.grove_service_admin import source_grant
from .peer.protocol import PeerError, wire_b64
from .state import audit

PREPARED = 'grove-transition-ready'
RELEASE = 'grove-transition-release'
WINDOW = 180


class Split(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    configuration: str = Field(pattern=r'^[a-f0-9]{64}$')
    name: str = Field(min_length=1, max_length=40)
    moving: list[governance.Node] = Field(min_length=1, max_length=64)
    selected: list[governance.Node] = Field(min_length=2, max_length=14)
    review: str | None = Field(default=None, pattern=r'^[a-f0-9]{64}$')
    compact: bool = False
    confirm: bool


def sign(state, kind, payload):
    return grove.signed(kind, {**payload, 'public_key': wire_b64(state.identity()[1])}, state.signing_key())


def validate(state, db, plan, actor):
    old, origins, users = founding.directory(db)
    current = grove_continuity.read_anchor(db)[1]
    check(plan['old'] == old['id'] and actor == plan['actor']
          and plan['configuration'] == voters.current_id(current)
          and plan['checkpoint'] == voters.digest(voters.checkpoint(state, db)))
    check(plan['expires'] - WINDOW - grove.CLOCK_SKEW <= time.time() < plan['expires'])
    moving = set(plan['moving'])
    check(moving < origins.keys() and moving and plan['source'] in origins)
    check(plan['remaining']['realm']['id'] == old['id'] and plan['moving_group']['realm']['id'] != old['id'])
    check(plan['remaining']['realm']['name'] == old['name'])
    administrator = [u for u in users if u['id'] == actor and u['role'] == 'node_admin']
    check(len(administrator) == 1)
    for side, members, profiles in ((plan['remaining'], origins.keys() - moving, users),
                                     (plan['moving_group'], moving, administrator)):
        electorate = sorted(members & set(plan['selected']))
        check((1 if plan['compact'] is True else voters.MIN_VOTERS) <= len(electorate) <= voters.MAX_VOTERS)
        founding.inspect_side(side, {n: origins[n] for n in members}, electorate, profiles)
        check(pool.side_rosters(side) == pool.rosters(pool.rotation.effective(db, current), profiles, members))
    check(plan['remaining']['policy']['mesh_id'] != plan['moving_group']['policy']['mesh_id'])
    return sorted(origins)


def backup(state, identifier):
    path = state.directory / ('before-grove-' + identifier + '.sqlite3')
    temp = path.with_suffix('.partial')
    with state.connect(read_only=True) as reader:
        try:
            os.close(os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
            with closing(sqlite3.connect(temp)) as dest:
                reader.backup(dest)
                check(dest.execute('PRAGMA quick_check').fetchone()[0] == 'ok', '本机切换前备份检查失败。')
            os.replace(temp, path)
        finally:
            temp.unlink(missing_ok=True)


def verify_ballots(ballots, job):
    check(isinstance(ballots, dict) and sorted(ballots) == job['nodes'] and all(ballots.values()),
          '尚未收到全部节点的预演回执。')
    for node, envelope in ballots.items():
        signer, data = voters.verified_node(PREPARED, envelope)
        check(node == signer and data['id'] == job['id'], '节点预演回执与本次计划不一致。')


def release(db, saved, proof):
    job = saved.get('transition')
    check(job, '此节点没有等待提交的计划。')
    signer, decision = voters.verified_node(RELEASE, proof['release'])
    check(signer == job.get('signer', job['source']) and decision['id'] == job['id']
          and decision['ballots'] == voters.digest(proof['ballots'])
          and decision['at'] <= job['expires'] and decision['at'] >= job['expires'] - WINDOW)
    verify_ballots(proof['ballots'], job)
    if job.get('decision'):
        check(job['decision'] == proof)
    else:
        job.update(decision=proof, at=decision['at'])
        voters.save_local_state(db, saved)
    return {'accepted': job['id']}


def handle(service, pair, params):
    state, local = service.state, service.remote.local_id
    source = pair.node_id if pair else local
    phase = params['phase']
    with state.connect(write=True) as db:
        service.authorize_member(db, pair)
        saved = voters.local_state(db)
        if phase == 'commit':
            return release(db, saved, params['proof'])
        if phase == 'cancel':
            job = saved.get('transition')
            if job and job['source'] == source and job['id'] == params['id'] and not job.get('decision'):
                saved.pop('transition')
                voters.save_local_state(db, saved)
            return {}
        actor = voters.authorize(state, db, params['identity'], pair)[1]
        voters.require_unlocked(db)
        grove_accounts.require_no_accepted_changes(db)
        check(not any(j['status'] == 'pending' for j in voters.jobs(db)))
        if phase == 'describe':
            old, origins, users = founding.directory(db)
            check(local in origins and params['configuration'] == voters.current_id(grove_continuity.read_anchor(db)[1]))
            material = founding.member_material(service, db, params['selected'], origins[local])
            anchor = grove_continuity.read_anchor(db)[1]
            holders = pool.rosters(pool.rotation.effective(db, anchor), users, origins)
            material['login_ids'] = sorted(pool.local_records(state, db, users, holders))
            return {'material': material, 'admin': actor}
        check(phase in ('stage', 'merge'))
        plan = voters.unpack(params['plan'])
        if phase == 'merge':
            from . import grove_merge
            own, first, second = grove_merge.validate(state, db, plan, source, actor)
            side = plan['merged']
            nodes = sorted(side['leaves'])
            extra = {'signer': second['source'], 'merge': True, 'local_nodes': sorted(own['origins'])}
            installed_actor = first['actor']
        else:
            check(plan['source'] == source)
            nodes = validate(state, db, plan, actor)
            side = plan['moving_group'] if local in plan['moving'] else plan['remaining']
            own, extra, installed_actor = plan, {}, actor
        # Each member checks its own entry before signing the plan. A mixed
        # version coordinator must not silently discard a non-default port.
        from .ports import LEGACY_MESH_PORT
        port = service.config.mesh_advertise_port or db.execute('SELECT listen_port FROM mesh_profile').fetchone()[0]
        declared = side.get('mesh_ports', {}).get(local)
        if declared is None:
            declared = next((v['port'] for v in side['policy']['voters'] if v['node_id'] == local), LEGACY_MESH_PORT)
        check(declared == port, 'Mesh 端口已变化或方案未保留自定义端口，请更新发起节点并重新预检。')
        identifier = voters.digest(plan)
        receipt = {'id': identifier, 'actor': installed_actor, 'name': side['realm']['name']}
        if phase == 'stage':
            extra['sealed'] = pool.stage(service, db, 'split', plan, params['replicas'])
        db.execute('SAVEPOINT rehearsal')
        founding.install(state, db, side, own['old'], receipt, extra.get('sealed'))
        db.execute('ROLLBACK TO rehearsal')
        db.execute('RELEASE rehearsal')
        backup(state, identifier)
        saved['transition'] = {**receipt, **extra, 'source': source, 'nodes': nodes, 'side': side, 'old': own['old'],
                               'expires': plan['expires'], 'checkpoint': own['checkpoint'],
                               'configuration': own['configuration']}
        voters.save_local_state(db, saved)
        audit(db, actor, source, 'grove.transition_prepared', identifier)
        return sign(state, PREPARED, {'id': identifier})


def tick(state, *, now=None):
    with state.connect(read_only=True) as db:
        job = voters.local_state(db).get('transition')
        if not job or not job.get('decision'):
            return None
        if (time.time() if now is None else now) < job['at']:
            return job
    with state.lock('maintenance.lock'), state.connect(write=True) as db:
        if job != voters.local_state(db).get('transition'):
            return None
        check(job['checkpoint'] == voters.digest(voters.checkpoint(state, db))
              and job['configuration'] == voters.current_id(grove_continuity.read_anchor(db)[1]))
        receipt = {k: job[k] for k in ('id', 'actor', 'name', 'decision')}
        if job.get('merge'):
            receipt['merge'] = True
        founding.install(state, db, job['side'], job['old'], receipt, job.get('sealed'))
    return None


def status(state):
    with state.connect(read_only=True) as db:
        saved = voters.local_state(db)
        if job := saved.get('transition'):
            phase = 'committing' if job.get('decision') else 'preparing' if job['expires'] > time.time() else 'expired'
            return {'phase': phase, 'merge': bool(job.get('merge')), 'name': job['name'], 'id': job['id'], 'at': job.get('at', job['expires'])}
        if receipt := saved.get('last_transition'):
            return {'phase': 'done', 'merge': bool(receipt.get('merge')), 'name': receipt['name'], 'id': receipt['id']}
        return {'phase': 'idle'}


def recovery(state, proof=None):
    with state.connect(write=bool(proof), read_only=not proof) as db:
        saved = voters.local_state(db)
        job = saved.get('transition') or saved.get('last_transition')
        check(job, '没有等待恢复的切换计划。')
        if not proof:
            check(job.get('decision'), '本机尚未收到提交回执。')
            return {'proof': voters.pack(job['decision'])}
        try:
            check(job['checkpoint'] == voters.digest(voters.checkpoint(state, db))
                  and job['configuration'] == voters.current_id(grove_continuity.read_anchor(db)[1]))
            return release(db, saved, voters.unpack(proof))
        except (ValueError, TypeError, KeyError, zlib.error) as error:
            raise PeerError('INVALID_REQUEST', '提交回执与本机预演不匹配。') from error


async def coordinate(service, request, identity):
    local, remote, state = service.remote.local_id, service.remote, service.state
    check(request.confirm and request.name.strip() and request.name.isprintable(), '请确认新 Grove 名称与成员分配。')
    preview = governance.Preview(split=True, selected=request.selected, moving=request.moving,
                                 compact=request.compact, refresh=True)
    with state.connect(read_only=True) as db:
        actor_id = voters.authorize(state, db, identity, None)[1]
    result = await service.planner.preview(preview, actor_id, identity=identity)
    check(result['configuration'] == request.configuration and result['passed'] and not result['remaining']['unready'],
          '分裂需要全部成员升级并在线，两侧均须通过预检。')
    check(request.review is None or result['review'] == request.review, '节点分配、投票名单或风险已变化，请重新核对方案。')
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        actor = voters.authorize(state, db, identity, None)[1]
        old, origins, users = founding.directory(db)
        check(old['name'] != request.name.strip(), '新 Grove 请使用不同的名称。')
        checkpoint = voters.digest(voters.checkpoint(state, db))
        anchor = pool.rotation.effective(db, grove_continuity.read_anchor(db)[1])
    nodes, moving = sorted(origins), set(request.moving)
    check(nodes == sorted(m['id'] for m in result['members']))
    params = {'action': 'transition', 'identity': identity}
    replies = await service.gather(nodes, {**params, 'phase': 'describe', 'selected': request.selected,
                                           'configuration': request.configuration})
    check(all(r and r['admin'] == actor for r in replies.values()), '部分成员未确认管理员身份或尚未支持分裂。')
    material = {n: r['material'] for n, r in replies.items()}
    check(all('port' in item for item in material.values()),
          '部分成员未上报实际 Mesh 端口，请先更新这些成员再分裂，以免切换后失联。')
    now = int(time.time())
    plan = {'old': old['id'], 'actor': actor, 'checkpoint': checkpoint, 'expires': now + WINDOW, 'source': local,
            'selected': request.selected, 'moving': request.moving, 'compact': request.compact,
            'configuration': request.configuration}
    for name, members in [('moving', moving), ('remaining', origins.keys() - moving)]:
        new = name == 'moving'
        profiles = [u for u in users if u['id'] == actor] if new else users
        plan['moving_group' if new else 'remaining'] = founding.found(
            'grv1-' + secrets.token_hex(16) if new else old['id'], request.name.strip() if new else old['name'],
            {n: origins[n] for n in members}, result[name]['voters'],
            profiles, material, now, identity_nodes=pool.rosters(anchor, profiles, members))
    identifier = voters.digest(plan)
    try:
        packed = voters.pack(plan)
        packages = await pool.packages(service, nodes, 'split', plan=packed, identity=identity)
        ballots = await pool.deliver(service, packages, {**params, 'phase': 'stage', 'plan': packed})
        check(all(ballots.values()), '有节点未通过实际切换预演。请核对登录校验副本、磁盘空间和成员状态。')
        verify_ballots(ballots, {'nodes': nodes, 'id': identifier})
        at = int(time.time()) + 40
        check(at < plan['expires'], '预演耗时过长，请重新核对。')
    except (Exception, asyncio.CancelledError):
        await service.gather(nodes, {'action': 'transition', 'phase': 'cancel', 'id': identifier})
        raise
    proof = {'ballots': ballots, 'release': sign(state, RELEASE,
             {'id': identifier, 'at': at, 'ballots': voters.digest(ballots)})}
    commit = {'action': 'transition', 'phase': 'commit', 'proof': proof}
    await service.rpc(local, commit)
    service.wake.set()
    replies = await service.gather(set(nodes) - {local}, commit)
    return {'id': identifier, 'at': at, 'waiting': [n for n, r in replies.items() if not r]}


async def split(service, request, actor):
    identity = await service.remote.work(source_grant, service.state, service.remote.local_id, None, actor, 'voters')
    async with service.lock:
        return await coordinate(service, request, identity)

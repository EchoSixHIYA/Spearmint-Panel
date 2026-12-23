"""Joint cutover between two independently authenticated Grove coordinators.

The browser moves public descriptors and signed receipts. Session grants never
leave their respective Grove. A proposal alone cannot change either roster.
"""
from ipaddress import ip_address
import time
import zlib

from . import (grove_continuity, grove_founding as founding, grove_governance as governance,
               grove_transition as transition, grove_voters as voters)
from .grove_founding import check
from . import grove_identity_pool as pool
from .peer.grove_service_admin import source_grant
from .peer.protocol import PeerError

OFFER = 'grove-merge-inventory'


async def describe(service, identity, peer):
    state = service.state
    preview = await service.planner.preview(governance.Preview(refresh=True))
    check(preview['current'] and not preview['pending'] and preview['ready'] == len(preview['roster'])
          and all(m['status'] == 'ready' for m in preview['members']), '合并前两侧所有节点都需要在线并完成同步。')
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        actor = voters.authorize(state, db, identity, None)[1]
        realm, origins, users = founding.directory(db)
        checkpoint = voters.digest(voters.checkpoint(state, db))
        check(preview['configuration'] == voters.current_id(grove_continuity.read_anchor(db)[1]))
    check(peer not in origins)
    replies = await service.gather(origins, {'action': 'transition', 'phase': 'describe', 'identity': identity,
                                             'selected': preview['roster'], 'configuration': preview['configuration']})
    check(all(r and r['admin'] == actor for r in replies.values()), '部分节点未确认本次合并。')
    from .grove_metadata import profiles
    labels = {n: p['note'] for n, p in profiles(state).items() if n in origins and p['note']}
    info = {'labels': labels, 'old': realm['id'], 'name': realm['name'], 'actor': actor, 'source': service.remote.local_id,
            'peer': peer, 'configuration': preview['configuration'], 'checkpoint': checkpoint, 'origins': origins,
            'roster': preview['roster'], 'users': users, 'material': {n: r['material'] for n, r in replies.items()},
            'expires': int(time.time()) + 600}
    return {'info': info, 'signature': transition.sign(state, OFFER, {'digest': voters.digest(info)})}


def verified(offer):
    info = offer['info']
    node, signature = voters.verified_node(OFFER, offer['signature'])
    check(node == info['source'] and node in info['origins'] and signature['digest'] == voters.digest(info))
    check(time.time() < info['expires'] <= time.time() + 660, '合并邀请已过期，请重新发起。')
    check(set(info['roster']) <= info['origins'].keys() and info['roster']
          and info['roster'] == sorted(set(info['roster'])) and len(info['roster']) <= voters.MAX_VOTERS)
    labels = info.get('labels', {})
    check(isinstance(labels, dict) and labels.keys() <= info['origins'].keys()
          and all(isinstance(label, str) and len(label) <= 80 and label.isprintable() for label in labels.values()))
    return info


def joint_roster(first, second):
    # All members of both original electorates still sign the transition.
    # Cap the *new* roster only. Retain each side's voters where possible.
    def priority(side, node):
        address = side['material'][node]['address']
        try:
            public = ip_address(address).is_global
        except ValueError:
            public = False
        return not public, node != side['source'], node

    sides = [sorted(s['roster'], key=lambda node: priority(s, node)) for s in (first, second)]
    while sum(map(len, sides)) > voters.MAX_VOTERS:
        sides[1 if len(sides[1]) >= len(sides[0]) else 0].pop()
    return sorted(sides[0] + sides[1])


def combine(offers):
    first, second = map(verified, offers)
    check(first['peer'] == second['source'] and second['peer'] == first['source']
          and first['old'] != second['old'] and first['origins'].keys().isdisjoint(second['origins']))
    origins = {**first['origins'], **second['origins']}
    check(len(origins) <= 64, '合并后超过成员数量上限。')
    roster = joint_roster(first, second)
    check(len(roster) >= voters.MIN_VOTERS, '合并至少需要 3 台投票节点，请先增加投票节点。')
    check(len({origins[n] for n in roster}) == len(roster), '两侧投票节点有重复的面板地址。')
    users = {}
    for user in first['users'] + second['users']:
        who = user['person_id']
        if who in users:
            check(users[who]['role'] == user['role'] and users[who]['name'] == user['name'],
                  '同一人在两侧的账号名或角色不同，请先统一。')
            check(users[who] == user or (user.get('device_key') and users[who].get('device_key') == user['device_key']),
                  '账号凭据版本不同，请先绑定同一个个人账号。')
        else:
            users[who] = user
    check(len(users) <= 64 and len({u['name'].casefold() for u in users.values()}) == len(users)
          and len({u['id'] for u in users.values()}) == len(users), '两侧存在同名的不同账号，或合并后账号超过上限。')
    admins = [next((u for u in info['users'] if u['id'] == info['actor'] and u['role'] == 'node_admin'), None)
              for info in (first, second)]
    check(all(admins) and admins[0]['person_id'] == admins[1]['person_id'],
          '执行合并需要在两侧使用同一位个人管理员。')
    return first, second, origins, roster, sorted(users.values(), key=lambda u: u['id'])


def identity_rosters(first, second, users):
    # Never pool potentially divergent secrets from two independently operated
    # realms. Keep one origin per user and grow small rosters after ratification.
    roots = {}
    for u in users:
        if u.get('device_key'):
            continue
        sources = [[n for n in side['origins'] if u['id'] in side['material'][n]['login_ids']]
                   for side in (first, second) if u in side['users']]
        roots[u['id']] = sorted(max(sources, key=len))
        check(roots[u['id']], '合并前需要恢复缺失的登录校验副本。')
    return roots


def build(offers):
    first, second, origins, roster, users = combine(offers)
    material = {**first['material'], **second['material']}
    now = int(time.time())
    merged = founding.found(first['old'], first['name'], origins, roster, users, material, now,
                            identity_nodes=identity_rosters(first, second, users))
    return {'offers': offers, 'merged': merged, 'expires': now + transition.WINDOW}


def validate(state, db, plan, source, actor):
    first, second, origins, roster, users = combine(plan['offers'])
    own = first if source == first['source'] else second
    realm, members, local_users = founding.directory(db)
    check(own['source'] == source and own['actor'] == actor and own['old'] == realm['id']
          and own['origins'] == members and own['users'] == local_users and own['name'] == realm['name'])
    anchor = grove_continuity.read_anchor(db)[1]
    check(sorted(anchor['voters']) == own['roster'] and own['configuration'] == voters.current_id(anchor)
          and own['checkpoint'] == voters.digest(voters.checkpoint(state, db)))
    check(time.time() < plan['expires'] <= time.time() + transition.WINDOW + 60, '合并预演已过期，请重新发起。')
    side = plan['merged']
    check(side['realm']['id'] == first['old'] and side['realm']['name'] == first['name'])
    policy = founding.inspect_side(side, origins, roster, users)
    check(pool.side_rosters(side) == identity_rosters(first, second, users))
    own_rosters = pool.rosters(pool.rotation.effective(db, anchor), local_users, members)
    for uid, nodes in own_rosters.items():
        check(sorted(n for n in members if uid in own['material'][n]['login_ids']) == nodes,
              '合并前需要恢复缺失的登录校验副本。')
    for info in (first, second):
        for node in set(info['roster']).intersection(roster):
            entry = info['material'][node]
            voter = policy.voters[node]
            check((entry['address'], entry['port']) == (voter.address, voter.port)
                  and founding.credentials.certificate(entry['ca'].encode()) == voter.authority)
    return own, first, second


def review(service, plan, identity, peer):
    with service.state.connect(read_only=True) as db:
        db.execute('BEGIN')
        actor = voters.authorize(service.state, db, identity, None)[1]
        own, first, second = validate(service.state, db, plan, service.remote.local_id, actor)
        check(own['peer'] == peer)
    roster = {v['node_id'] for v in plan['merged']['policy']['voters']}
    sides = [{'id': info['old'], 'name': info['name'], 'nodes': [
        {'id': node, 'name': info.get('labels', {}).get(node), 'origin': info['origins'][node],
         'voter': node in roster, 'was_voter': node in info['roster']}
        for node in sorted(info['origins'], key=lambda n: (n not in roster, n))]}
        for info in (first, second)]
    return {'name': first['name'], 'from': second['name'], 'members': len(plan['merged']['leaves']),
            'sides': sides, 'voters': len(roster), 'expires': plan['expires'],
            'accounts': [{'name': p['name'], 'admin': p['role'] == 'node_admin'}
                         for p in combine(plan['offers'])[4]]}


async def prepare(service, plan, identity, accepting, prior):
    first, second = map(verified, plan['offers'])
    own = second if accepting else first
    check(own['source'] == service.remote.local_id)
    identifier = voters.digest(plan)
    if accepting:
        transition.verify_ballots(prior, {'nodes': sorted(first['origins']), 'id': identifier})
    nodes = sorted(own['origins'])
    ballots = await service.gather(nodes, {'action': 'transition', 'phase': 'merge', 'plan': voters.pack(plan),
                                           'identity': identity})
    try:
        transition.verify_ballots(ballots, {'nodes': nodes, 'id': identifier})
        at = int(time.time()) + 40
        check(at < plan['expires'], '合并预演超时，请重新发起。')
    except (TypeError, ValueError, KeyError, PeerError):
        await service.gather(nodes, {'action': 'transition', 'phase': 'cancel', 'id': identifier})
        raise PeerError('CONFLICT', '部分成员没有完成合并预演，请核对两侧成员状态和登录能力。')
    if not accepting:
        return {'ballots': voters.pack(ballots)}
    ballots = dict(sorted({**prior, **ballots}.items()))
    proof = {'ballots': ballots, 'release': transition.sign(service.state, transition.RELEASE,
             {'id': identifier, 'at': at, 'ballots': voters.digest(ballots)})}
    packed = voters.pack(proof)
    return {'proof': packed, **await finish(service, proof)}


async def finish(service, proof):
    with service.state.connect(read_only=True) as db:
        job = voters.local_state(db).get('transition')
        check(job and job.get('merge') and job['source'] == service.remote.local_id)
    commit = {'action': 'transition', 'phase': 'commit', 'proof': proof}
    await service.rpc(service.remote.local_id, commit)
    service.wake.set()
    nodes = set(job['local_nodes']) - {service.remote.local_id}
    replies = await service.gather(nodes, commit)
    return {'accepted': True, 'waiting': sorted(n for n in nodes if not replies.get(n))}


async def request(service, actor, action, data):
    try:
        check(isinstance(data, dict) and actor.grove, '请使用本集群管理员登录。')
        identity = await service.remote.work(source_grant, service.state, service.remote.local_id, None, actor, 'voters')
        async with service.lock:
            if action == 'finish':
                proof = voters.unpack(data['proof'])
                with service.state.connect(read_only=True) as db:
                    job = voters.local_state(db).get('transition')
                    check(job and job.get('signer') == data['peer'])
                return await finish(service, proof)
            peer = data['peer']
            from .peer.protocol import NODE_ID, matches
            check(matches(NODE_ID, peer))
            if action == 'offer':
                return {'offer': voters.pack(await describe(service, identity, peer))}
            if action == 'plan':
                offer = voters.unpack(data['offer'])
                check(verified(offer)['source'] == peer)
                plan = build([offer, await describe(service, identity, peer)])
            else:
                plan = voters.unpack(data['plan'])
            details = review(service, plan, identity, peer)
            if action in ('plan', 'review'):
                return {'summary': details, 'plan': voters.pack(plan)}
            check(action in ('prepare', 'accept') and data['confirmed'] is True)
            return await prepare(service, plan, identity, action == 'accept',
                                 voters.unpack(data['ballots']) if action == 'accept' else None)
    except (KeyError, ValueError, TypeError, zlib.error) as exc:
        raise PeerError('INVALID_REQUEST', '合并计划或回执格式不正确。') from exc

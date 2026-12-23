"""Account-scoped password replicas, independent of Mesh signing authorities.

Only durable membership participates in placement. A missed heartbeat, an
unreachable peer or a quarantine must never lower either quorum.
"""
import json
import time
from collections import defaultdict

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hpke
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from . import grove_replica_rotation as rotation
from . import factors, grove, grove_accounts, grove_availability, grove_continuity
from . import grove_founding as founding, grove_login, grove_voters as voters
from .grove_founding import check
from .peer import quarantine
from .peer.protocol import PeerError, parse_b64, wire_b64
from .state import StateError, audit

COPIES = 3
KEY = 'grove-replica-recipient-v1'
PACKET = 'grove-replica-transfer-v1'
SUITE = hpke.Suite(hpke.KEM.X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_128_GCM)


def validate_rosters(rosters, members, users):
    expected = {u['id'] for u in users if u['enabled'] and not u.get('device_key')}
    check(isinstance(rosters, dict) and rosters.keys() == expected)
    for nodes in rosters.values():
        check(isinstance(nodes, list) and 1 <= len(nodes) <= COPIES
              and all(n in members for n in nodes) and nodes == sorted(set(nodes)))


def seeds(anchor, uid):
    # Old signed directories predate explicit placement. Use their immutable
    # enrollment roster exactly once as the initial set, never a later election.
    return set(anchor.get('identity_nodes', {}).get(uid, anchor.get('_base_voters', anchor['voters'])))


def place(anchor, uid, members):
    retained = seeds(anchor, uid)
    founders = set(anchor.get('founders', ()))
    order = sorted(members, key=lambda n: (n not in retained, n not in founders, voters.digest([uid, n])))
    return sorted(order[:COPIES])


def rosters(anchor, users, members):
    return {u['id']: place(anchor, u['id'], members) for u in users if not u.get('device_key')}


def for_account(db, anchor, uid):
    nodes = [r[0] for r in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')]
    return {**anchor, '_identity_nodes': place(rotation.effective(db, anchor), uid, nodes)}


def side_rosters(side):
    realm = side['realm']
    return grove.verified('login-continuity', side['anchor'], parse_b64(realm['public_key'], 32))['identity_nodes']


def local_records(state, db, users, rosters):
    node = state.identity()[0]
    steps = {r['user_id']: (r['epoch'], r['last_step']) for r in db.execute(
        'SELECT user_id,epoch,last_step FROM grove_login_verifier')}
    profiles = [u for u in users if node in rosters.get(u['id'], ())
                and u['id'] in steps and u['epoch'] == steps[u['id']][0]]
    records = {}
    for profile in profiles:
        try:
            material = founding.credentials_for(state, db, [profile])
            if material:
                grove_login.verify_record(material[0])
                records[profile['id']] = material[0], steps[profile['id']][1]
        except (StateError, ValueError, TypeError):
            # One unreadable record must not block unrelated accounts.
            continue
    return records


def topology(state, db, operation, plan=None):
    """Every participant computes its own source and destination allowlists."""
    grove_availability.require_current(db)
    voters.require_unlocked(db)
    grove_accounts.require_no_accepted_changes(db)
    realm, origins, users = founding.directory(db)
    original = grove_continuity.read_anchor(db)[1]
    anchor = rotation.effective(db, original)
    check(state.identity()[0] in origins)
    old = rosters(anchor, users, origins)
    if operation == 'move':
        check(plan['uid'] in old)
        old = {plan['uid']: sorted(seeds(anchor, plan['uid']))}
        new = {plan['uid']: plan['nodes']}
    elif operation == 'split':
        new = {uid: sorted(nodes + side_rosters(plan['moving_group']).get(uid, []))
               for uid, nodes in side_rosters(plan['remaining']).items()}
    elif operation == 'retire':
        new = rosters(anchor, users, origins.keys() - {plan['target']})
    else:
        check(operation == 'repair' and plan is None)
        new = old
    scope = voters.digest([operation, realm['id'], voters.current_id(original), voters.checkpoint(state, db),
                           sorted(origins), users, old, new, plan])
    return scope, old, new, users, anchor


def authorize(service, db, pair, p):
    from . import grove_retirement as retirement, grove_transition as transition
    from .peer.grove_service_admin import require_member

    service.authorize_member(db, pair)
    local = service.remote.local_id
    if pair:
        require_member(db, local, pair)
    source = pair.node_id if pair else local
    operation = p['operation']
    if operation == 'move':
        layout = rotation.check_move(service, db, source, p['plan'])
        rotation.validate(p['plan'], p['proofs'], layout[1][p['plan']['uid']])
        return layout
    if operation == 'repair':
        check('plan' not in p and not service.retirement.job)
        return topology(service.state, db, operation)
    actor = voters.authorize(service.state, db, p['identity'], pair)[1]
    if operation == 'split':
        plan = voters.unpack(p['plan'])
        check(plan['source'] == source)
        transition.validate(service.state, db, plan, actor)
    else:
        check(operation == 'retire')
        plan = p['plan']
        check(plan['target'] != retirement.ALL and -5 <= time.time() - plan['issued'] <= 30)
        context = retirement.scope(service.state, db, plan['target'], source, actor)
        check(all(plan[k] == v for k, v in context.items()))
        ids = context['validators']
        retirement.verify_votes(retirement.APPROVAL, p['votes'], voters.digest(plan), ids, len(ids) // 2 + 1)
    return topology(service.state, db, operation, plan)


def recipient(service, db, layout, *, repair=False):
    from .grove_transition import sign
    scope, old, new, users, _ = layout
    local = service.remote.local_id
    need = {uid for uid, nodes in new.items() if local in nodes}
    if repair:
        need.difference_update(local_records(service.state, db, users, old))
    # Keep private keys only in this process. A restarted rehearsal starts fresh.
    now = int(time.time())
    keys = service.replica_keys
    for key, (expiry, _) in keys.copy().items():
        if expiry < now or len(keys) >= 8:
            keys.pop(key, None)
    key = X25519PrivateKey.generate()
    pub = wire_b64(key.public_key().public_bytes_raw())
    keys[pub] = (now + 180, key)
    return sign(service.state, KEY, {'scope': scope, 'key': pub, 'need': sorted(need), 'issued': now})


def recipients(layout, keys):
    scope, _, new, _, _ = layout
    result = {}
    for node, envelope in keys.items():
        signer, data = voters.verified_node(KEY, envelope)
        check(node == signer and data['scope'] == scope and -grove.CLOCK_SKEW <= time.time() - data['issued'] < 180)
        check(isinstance(data['need'], list) and len(data['need']) <= len(new)
              and all(node in new[uid] for uid in data['need']))
        result[node] = data
    return result


def handle(service, pair, p):
    from .grove_transition import sign
    try:
        if p['phase'] == 'approve':
            check(p['operation'] == 'move' and pair is not None)
            with service.state.connect(write=True) as db:
                service.authorize_member(db, pair)
                from .peer.grove_service_admin import require_member
                require_member(db, service.remote.local_id, pair)
                return rotation.approve(service, db, pair.node_id, p['plan'])
        with service.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            layout = authorize(service, db, pair, p)
            scope, old, _, users, anchor = layout
            local = service.remote.local_id
            if p['phase'] == 'key':
                check(p['operation'] in ('split', 'retire'))
                return recipient(service, db, layout)
            check(p['phase'] == 'seal')
            keys = recipients(layout, p['keys'])
            if p['operation'] in ('repair', 'move'):
                check(set(keys) == {pair.node_id if pair else local})
            else:
                # Independent witnesses of this exact, authorized rehearsal.
                check(len(set(anchor['voters']).intersection(keys)) > len(anchor['voters']) // 2)
            records = local_records(service.state, db, users, old)
            result = {}
            for node, data in keys.items():
                wanted = {uid: records[uid] for uid in data['need'] if uid in records}
                if not wanted or quarantine.contains(db, node):
                    continue
                pk = X25519PublicKey.from_public_bytes(parse_b64(data['key'], 32))
                info = grove.encoded([PACKET, scope, local, node, data['key']])
                body = wire_b64(SUITE.encrypt(grove.encoded(wanted), pk, info))
                result[node] = [body, sign(service.state, PACKET, {'digest': voters.digest([data, body])})]
            return result
    except (TypeError, ValueError, KeyError, IndexError, AttributeError, StateError) as exc:
        raise PeerError('DENIED', '登录副本迁移请求无效。') from exc


def decode(service, db, layout, package):
    scope, old, _, users, anchor = layout
    local = service.remote.local_id
    data = recipients(layout, {local: package['key']})[local]
    expires, private = service.replica_keys.pop(data['key'])
    check(expires >= time.time())
    profiles = {u['id']: u for u in users}
    valid = defaultdict(dict)
    for sender, (body, signature) in package['packets'].items():
        if quarantine.contains(db, sender):
            continue
        node, attestation = voters.verified_node(PACKET, signature)
        check(sender == node and attestation['digest'] == voters.digest([data, body]))
        info = grove.encoded([PACKET, scope, sender, local, data['key']])
        items = json.loads(SUITE.decrypt(parse_b64(body, 65536), private, info))
        for uid, (record, step) in items.items():
            check(uid in data['need'] and node in old[uid] and record['profile'] == profiles[uid]
                  and type(step) is int and -1 <= step <= time.time() // factors.TOTP_INTERVAL + 1)
            grove_login.verify_record(record)
            valid[uid][node] = (record, step)
    resolved = {}
    for uid in data['need']:
        # A smaller signed founding set can seed expansion, never a smaller
        # set obtained by counting only the peers which happened to respond.
        original = seeds(anchor, uid)
        for record, _ in valid[uid].values():
            matches = {n: step for n, (r, step) in valid[uid].items() if r == record}
            if len(matches) > len(old[uid]) // 2 or (
                    len(original) < len(old[uid]) and len(original.intersection(matches)) > len(original) // 2):
                resolved[uid] = (record, max(matches.values()))
                break
        check(uid in resolved, '登录校验副本未达到一致多数，本次迁移未生效。')
    return resolved


def stage(service, db, operation, plan, package):
    try:
        layout = topology(service.state, db, operation, plan)
        records = decode(service, db, layout, package)
        check(records.keys() == {uid for uid, nodes in layout[2].items() if service.remote.local_id in nodes})
        factors.initialize_vault(service.state)
        return wire_b64(factors.seal(service.state, voters.digest(plan), json.dumps(records)))
    except (KeyError, ValueError, TypeError, InvalidTag, StateError) as exc:
        raise PeerError('CONFLICT', '登录校验副本迁移未完成，原配置保持不变。') from exc


def staged(state, digest, sealed):
    return json.loads(factors.unseal(state, digest, parse_b64(sealed, 131072)))


def install(state, db, records, *, replace=False):
    seen = set() if replace else {r[0] for r in db.execute('SELECT user_id FROM grove_login_verifier')}
    grove_login.store_records(state, db, [r for r, _ in records.values()], seen.union(records))
    for uid, (_, step) in records.items():
        db.execute('UPDATE grove_login_verifier SET last_step=max(last_step,?) WHERE user_id=?', (step, uid))


async def packages(service, nodes, operation, **args):
    """The coordinator forwards sealed data, never a reusable plaintext credential."""
    base = dict(action='replicas', operation=operation, **args)
    keys = await service.gather(nodes, {**base, 'phase': 'key'})
    check(all(keys.values()), '请确认全部节点已更新并可准备登录副本。')
    packets = await service.gather(nodes, {**base, 'phase': 'seal', 'keys': keys})
    return {n: {'key': key, 'packets': {s: p[n] for s, p in packets.items() if p and n in p}}
            for n, key in keys.items()}


async def deliver(service, packages, params):
    import asyncio
    async def send(node, package):
        return await service.gather([node], {**params, 'replicas': package})
    replies = await asyncio.gather(*(send(n, p) for n, p in packages.items()))
    return {n: reply[n] for reply in replies for n in reply}


def pending(service):
    with service.state.connect(read_only=True) as db:
        db.execute('BEGIN')
        if not grove_continuity.read_anchor(db) or service.retirement.job:
            return None
        layout = topology(service.state, db, 'repair')
        _, old, _, users, _ = layout
        local = service.remote.local_id
        missing = {uid for uid, nodes in old.items() if local in nodes}
        missing.difference_update(local_records(service.state, db, users, old))
        if missing:
            return {n for uid in missing for n in old[uid] if n != local}, recipient(service, db, layout, repair=True)


def receive_repair(service, package):
    with service.state.connect(write=True) as db:
        check(not service.retirement.job)
        layout = topology(service.state, db, 'repair')
        try:
            records = decode(service, db, layout, package)
        except (KeyError, TypeError, ValueError, InvalidTag) as exc:
            raise PeerError('CONFLICT', '登录校验副本暂未恢复。') from exc
        factors.initialize_vault(service.state)
        install(service.state, db, records)
        audit(db, 'grove', 'local', 'grove.login_replicas_restored', str(len(records)))


async def repair(service):
    request = await service.remote.work(pending, service)
    if request:
        nodes, key = request
        local = service.remote.local_id
        replies = await service.gather(nodes, {'action': 'replicas', 'operation': 'repair', 'phase': 'seal',
                                               'keys': {local: key}})
        await service.remote.work(receive_repair, service, {'key': key, 'packets': {
            n: reply[local] for n, reply in replies.items() if reply and local in reply}})

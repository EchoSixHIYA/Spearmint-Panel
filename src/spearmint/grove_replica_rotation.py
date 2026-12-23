"""Replace a persistently unreachable password holder without an election.

Each change carries a majority of the preceding identity roster and an
acknowledgement from the replacement. The signed lineage is public. Local
one-vote promises and uncommitted keys are never advertised.
"""
import time

from . import grove_continuity as continuity, grove_identity_pool as pool, grove_voters as voters
from .grove_founding import check
from .peer import quarantine
from .peer.protocol import PeerError
from .state import audit

DELAY = 15 * 60
APPROVE = 'grove-replica-handoff-v1'
STORED = 'grove-replica-installed-v1'


def history(db):
    return voters.local_state(db).get('identity_history', {})


def version(log):
    return voters.digest({uid: chain[-1]['change'] for uid, chain in log.items()})


def effective(db, anchor):
    overrides = {uid: chain[-1]['change']['nodes'] for uid, chain in history(db).items()}
    return {**anchor, 'identity_nodes': {**anchor.get('identity_nodes', {}), **overrides}}


def observe(service, nodes, replies):
    now = time.monotonic()
    if now - service.last_survey > 120:
        service.missing_since.clear()
    service.last_survey = now
    for n in nodes:
        if n == service.remote.local_id or replies.get(n):
            service.missing_since.pop(n, None)
        else:
            service.missing_since.setdefault(n, now)


def change_for(db, uid, nodes, target):
    previous = history(db).get(uid, [])
    envelope = continuity.read_anchor(db)[0]
    return {'anchor': continuity.anchor_digest(envelope), 'uid': uid, 'target': target,
            'previous': voters.digest(previous[-1]['change']) if previous else None, 'nodes': sorted(nodes)}


def proposal(service, db, uid, anchor, members):
    now = time.monotonic()
    if now - service.last_survey > 120:
        return None
    missing = service.missing_since.copy()
    original = pool.seeds(anchor, uid)
    placed = set(pool.place(anchor, uid, members))
    if placed - original and len(placed & original) > len(original) // 2:
        return change_for(db, uid, placed, min(placed - original))
    absent = [n for n in original if n in missing and now - missing[n] >= DELAY]
    if len(original) != pool.COPIES or not original <= members or len(absent) != 1:
        return None
    available = members - original - missing.keys() - quarantine.entries(db).keys()
    if not available:
        return None
    target = min(available, key=lambda n: voters.digest([uid, n]))
    return change_for(db, uid, (original - set(absent)) | {target}, target)


def retirement_changes(db, plan):
    anchor = effective(db, continuity.read_anchor(db)[1])
    _, _, users = pool.founding.directory(db)
    remaining = set(plan['members']) - {plan['target']}
    for uid, nodes in pool.rosters(anchor, users, remaining).items():
        old = pool.seeds(anchor, uid)
        if set(nodes) != old:
            yield uid, old, change_for(db, uid, nodes, min(set(nodes) - old or nodes))


def ready(state, db, plan):
    # Every member has already rehearsed the exact future records before
    # entering final confirmation. No promises are made during the cooldown.
    from .grove_transition import sign
    local = state.identity()[0]
    result = {}
    for uid, old, change in retirement_changes(db, plan):
        fields = {}
        if local in old:
            fields['approval'] = promise(state, db, change)
        if local == change['target']:
            fields['receipt'] = sign(state, STORED, {'change': voters.digest(change)})
        if fields:
            result[uid] = fields
    return result


def finalize(state, db, plan, proofs):
    from .grove_retirement import READY
    records = {node: voters.verified_node(READY, doc)[1].get('rotations', {}) for node, doc in proofs.items()}
    updates = {}
    for uid, old, change in retirement_changes(db, plan):
        approvals = {n: items[uid]['approval'] for n, items in records.items()
                     if n in old and 'approval' in items.get(uid, {})}
        receipt = records[change['target']][uid]['receipt']
        updates[uid] = history(db).get(uid, []) + [{'change': change, 'proofs': approvals, 'receipt': receipt}]
    if updates:
        accept(state, db, updates)


def check_move(service, db, source, change):
    check(not service.retirement.job)
    layout = pool.topology(service.state, db, 'move', change)
    _, old, _, _, anchor = layout
    members = {r[0] for r in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')}
    uid = change['uid']
    check(source == change['target'] and change == proposal(service, db, uid, anchor, members))
    check(service.remote.local_id in old[uid])
    return layout


def approve(service, db, source, change):
    layout = check_move(service, db, source, change)
    uid = change['uid']
    check(uid in pool.local_records(service.state, db, layout[3], layout[1]))
    return promise(service.state, db, change)


def promise(state, db, change):
    from .grove_transition import sign
    uid = change['uid']
    saved = voters.local_state(db)
    choices = saved.setdefault('identity_promises', {})
    # A minority partition cannot elect itself or authorize two replacements.
    check(choices.get(uid, change) == change)
    choices[uid] = change
    voters.save_local_state(db, saved)
    return sign(state, APPROVE, {'change': voters.digest(change)})


def validate(change, proofs, old):
    check(isinstance(proofs, dict) and len(old) // 2 < len(proofs) <= len(old))
    for n, doc in proofs.items():
        signer, data = voters.verified_node(APPROVE, doc)
        check(n == signer and n in old and data['change'] == voters.digest(change))


def accept(state, db, incoming):
    voters.require_unlocked(db)
    envelope, anchor = continuity.read_anchor(db)
    saved = voters.local_state(db)
    log = saved.setdefault('identity_history', {})
    check(isinstance(incoming, dict) and len(incoming) <= 64)
    members = {r[0] for r in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')}
    local = state.identity()[0]
    changed = False
    for uid, updates in incoming.items():
        check(isinstance(uid, str) and uid.startswith('usr1-') and isinstance(updates, list) and updates)
        chain = log.setdefault(uid, [])
        if len(updates) <= len(chain):
            continue
        old = set(chain[-1]['change']['nodes']) if chain else pool.seeds(anchor, uid)
        for entry in updates[len(chain):]:
            change = entry['change']
            target = change['target']
            previous = voters.digest(chain[-1]['change']) if chain else None
            check(change['anchor'] == continuity.anchor_digest(envelope) and change['uid'] == uid
                  and change['previous'] == previous and old)
            new = set(change['nodes'])
            check(target in new and 1 <= len(new) <= pool.COPIES and change['nodes'] == sorted(new)
                  and set(change) == {'anchor', 'uid', 'target', 'previous', 'nodes'}
                  and set(entry) == {'change', 'receipt', 'proofs'})
            validate(change, entry['proofs'], old)
            node, ack = voters.verified_node(STORED, entry['receipt'])
            check(node == target and ack['change'] == voters.digest(change))
            chain.append(entry)
            old = new
        check(old <= members | {row[0] for row in db.execute('SELECT node_id FROM grove_member_departure')})
        saved.get('identity_promises', {}).pop(uid, None)
        if local not in old:
            db.execute('DELETE FROM grove_login_verifier WHERE user_id=?', (uid,))
        changed = True
    if changed:
        # Never commit a history that peers cannot fetch on the next sync.
        voters.pack(log)
        voters.save_local_state(db, saved)
        audit(db, 'grove', 'local', 'grove.identity_roster_updated', version(log))


def synchronize(service, packed):
    if service.retirement.job:
        return
    with service.state.connect(write=True) as db:
        try:
            accept(service.state, db, voters.unpack(packed))
        except (TypeError, AttributeError, KeyError, IndexError, ValueError) as exc:
            raise PeerError('DENIED', '登录副本交接记录无效。') from exc


def candidate(service):
    if service.retirement.job:
        return None
    with service.state.connect(read_only=True) as db:
        db.execute('BEGIN')
        _, old, _, _, anchor = pool.topology(service.state, db, 'repair')
        members = {r[0] for r in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')}
        for uid in old:
            move = proposal(service, db, uid, anchor, members)
            if move and move['target'] == service.remote.local_id:
                layout = pool.topology(service.state, db, 'move', move)
                return move, pool.seeds(anchor, uid), pool.recipient(service, db, layout)


def commit(service, change, proofs, package):
    from .grove_transition import sign
    from . import factors
    with service.state.connect(write=True) as db:
        layout = pool.topology(service.state, db, 'move', change)
        uid = change['uid']
        validate(change, proofs, layout[1][uid])
        check(not service.retirement.job and change['target'] == service.remote.local_id)
        records = pool.decode(service, db, layout, package)
        check(set(records) == {uid})
        factors.initialize_vault(service.state)
        pool.install(service.state, db, records)
        entry = {'change': change, 'proofs': proofs,
                 'receipt': sign(service.state, STORED, {'change': voters.digest(change)})}
        accept(service.state, db, {uid: history(db).get(uid, []) + [entry]})


async def maintain(service):
    request = await service.remote.work(candidate, service)
    if not request:
        return
    change, old, key = request
    base = dict(action='replicas', operation='move', plan=change)
    replies = await service.gather(old, {**base, 'phase': 'approve'})
    proofs = {n: doc for n, doc in replies.items() if doc}
    validate(change, proofs, old)
    target = change['target']
    replies = await service.gather(old, {**base, 'phase': 'seal', 'proofs': proofs, 'keys': {target: key}})
    package = {'key': key, 'packets': {n: p[target] for n, p in replies.items() if p and target in p}}
    await service.remote.work(commit, service, change, proofs, package)

"""Ephemeral, same-side Mesh preferences for an administrator's split preview."""
import asyncio
import sqlite3

from . import grove_accounts, grove_continuity, grove_voters as voters
from .peer.grove_service_admin import source_grant
from .peer.protocol import PeerError
from .state import StateError


ACTION = 'split_links'
FANOUT = 3
SCHEDULE_TIMEOUT = 6
DIAL_STATES = {'candidate', 'tls_timeout', 'timeout', 'refused', 'capacity', 'failed'}


def dial_status(manager, members):
    """Only return member IDs and coarse outcomes. Never relay socket errors or addresses."""
    states = {}
    if not manager.dial_enabled:
        return states
    for node, pair in manager.admitted.copy().items():
        if node not in members or pair.legacy or not manager.dial_targets(pair):
            continue
        state = manager.states.get(node, {})
        detail = state.get('detail', '').lower() if state.get('status') == 'reconnecting' and node not in manager.neighbors else ''
        if not detail:
            states[node] = 'candidate'
        elif 'ssl handshake is taking longer' in detail:
            states[node] = 'tls_timeout'
        elif 'timed out' in detail or 'timeout' in detail or '10060' in detail:
            states[node] = 'timeout'
        elif 'refused' in detail or '10061' in detail:
            states[node] = 'refused'
        elif 'capacity' in detail:
            states[node] = 'capacity'
        else:
            states[node] = 'failed'
    return states


def targets(moving, reports, edges, result, *, retain=False, attempts=None):
    """Prefer public relays outside each node's currently reachable component.

    A hub can accept many connections, but each member initiates at most three.
    A reported address never counts as an edge.
    """
    from .grove_governance import reachable
    attempts = attempts or {}
    relay = {n for n in edges if reports[n]['relay']}
    outgoing = {}
    for name, group in (('moving', moving), ('remaining', edges.keys() - moving)):
        side = result[name]
        blocked = bool(set(side['issues']) & {'isolated', 'quorum'})
        if len(group) < 2 or not (blocked or retain):
            continue
        voters_here = set(side['voters'])
        paths = {n: reachable(n, group, edges, relay) for n in group} if blocked else {}
        # Only a relay can carry other members' traffic. Even when both
        # endpoints see everyone, a shorter link between them can bring two
        # *other* members within the Mesh hop limit.
        access = {n: path if n in relay else {n} for n, path in paths.items()}
        common = {n: set.intersection(*(paths[peer] for peer in users)) for n, users in access.items()}
        for node in sorted(group):
            outgoing[node] = set()
            if not blocked:
                continue
            available = reports[node].get('dial')
            candidates = group - {node} - edges[node]
            if available is not None:  # Unreported on older, rehearsal-capable peers.
                candidates &= available.keys()
            candidates = {n for n in candidates if not access[n] <= common[node]}
            ranked = sorted(candidates, key=lambda n: (
                attempts.get((node, n), 0), n in paths[node],
                available is not None and available[n] != 'candidate',
                not reports[n]['public'], n not in relay, n not in voters_here,
                -len(edges[n] & group), n))
            outgoing[node] = set(ranked[:FANOUT])
    requests = {}
    for node, dial in outgoing.items():
        incoming = {other for other in outgoing if node in outgoing[other]}
        side = moving if node in moving else edges.keys() - moving
        peers = incoming | dial | (edges[node] & side)
        if incoming or dial or (retain and peers):
            requests[node] = (sorted(dial), sorted(peers))
    return requests


def diagnostics(moving, reports, result, tried):
    """Explain missing links without treating a dial attempt as a heartbeat."""
    from .grove_governance import links, reachable
    edges = links(reports)
    if len(edges) != len(reports):
        return []
    relay = {n for n in edges if reports[n]['relay']}
    problems, shown = [], set()
    for name, group in (('moving', moving), ('remaining', reports.keys() - moving)):
        side = result[name]
        for node in sorted(set(side['disconnected'] + side['isolated'])):
            here = reachable(node, group, edges, relay)
            if frozenset(here) in shown:
                continue
            shown.add(frozenset(here))
            directions = [(src, dst) for a in sorted(here) for b in sorted(group - here)
                          if b not in edges[a] for src, dst in ((b, a), (a, b))]
            cause = next(((src, dst, code) for src, dst in directions if (src, dst) in tried
                          and (code := reports[src].get('dial', {}).get(dst)) and code != 'candidate'), None)
            if cause:
                src, dst, code = cause
                problems.append(dict(node=node, source=src, target=dst, reason=code))
            elif len(here) == 1 and directions and all(
                    'dial' in reports[src] and dst not in reports[src]['dial'] for src, dst in directions):
                problems.append(dict(node=node, reason='no_endpoint'))
    return problems


def validate(service, pair, params):
    """Check the existing Grove admin grant and the exact directory before scheduling."""
    if (params.keys() != {'action', 'identity', 'configuration', 'checkpoint', 'moving', 'peers', 'dial'}
            or params['action'] != ACTION):
        raise PeerError('INVALID_REQUEST', '组内连接预演参数不完整。')
    for key, limit in (('moving', 64), ('peers', 63), ('dial', FANOUT)):
        ids = params[key]
        if (not isinstance(ids, list) or len(ids) > limit or not all(isinstance(n, str) for n in ids)
                or len(set(ids)) != len(ids)):
            raise PeerError('INVALID_REQUEST', '组内连接名单无效。')
    local = service.remote.local_id
    with service.state.connect(read_only=True) as db:
        db.execute('BEGIN')
        service.authorize_member(db, pair)
        voters.authorize(service.state, db, params['identity'], pair)
        voters.require_unlocked(db)
        grove_accounts.require_no_accepted_changes(db)
        current = grove_continuity.read_anchor(db)
        if (not current or voters.current_id(current[1]) != params['configuration']
                or voters.digest(voters.checkpoint(service.state, db)) != params['checkpoint']):
            raise PeerError('CONFLICT', '成员目录已变化，请重新预检。')
        members = {row[0] for row in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')}
    moving, peers, dial = (set(params[key]) for key in ('moving', 'peers', 'dial'))
    side = moving if local in moving else members - moving
    if not (moving and moving < members and local in side and dial <= peers <= side - {local}):
        raise PeerError('DENIED', '只能预演同组成员之间的连接。')
    return peers, dial


async def receive(service, pair, params):
    peers, dial = await service.remote.work(validate, service, pair, params, rpc=pair is not None)
    scheduler = service.remote.manager.scheduler
    if scheduler is None:
        raise PeerError('CONFLICT', '当前节点未启用自动邻居调度。')
    # The scheduler and all its sockets belong to this event loop, not the DB worker.
    return {'scheduled': scheduler.reserve_split(peers, dial, cutover=False)}


async def schedule(service, catalog, moving, requests, actor, identity):
    if not requests:
        return set()
    if identity is None:
        identity = await service.remote.work(source_grant, service.state, service.remote.local_id,
                                             None, actor, 'voters')
    common = dict(action=ACTION, identity=identity, moving=sorted(moving),
                  configuration=catalog['configuration'], checkpoint=catalog['checkpoint'])
    slots = asyncio.Semaphore(4)
    accepted = set()

    async def one(node, dial, peers):
        async with slots:
            try:
                async with asyncio.timeout(3):
                    reply = await service.rpc(node, dict(common, dial=dial, peers=peers))
                    if isinstance(reply, dict) and reply.get('scheduled') is True:
                        accepted.add(node)
            except (PeerError, OSError, ValueError, KeyError, StateError, sqlite3.Error, TimeoutError):
                pass

    try:
        async with asyncio.timeout(SCHEDULE_TIMEOUT):
            await asyncio.gather(*(one(node, *args) for node, args in requests.items()))
    except TimeoutError:
        pass
    return accepted


def protect_cutover(manager, job):
    """Keep only same-side links across certificate rotation. Never pin a cross-Grove relay."""
    scheduler = getattr(manager, 'scheduler', None)
    if not scheduler or job.get('merge') or not job.get('decision'):
        return
    own = set(job['side']['leaves']) - {manager.local_id}
    # New sessions must still satisfy the new Mesh policy after cutover.
    preserve = {n for n in own if n in manager.neighbors and not manager.neighbors[n].session.closed}
    if scheduler.split_committed and scheduler.clock() < scheduler.split_until:
        preserve.update(own & scheduler.split_peers)
    scheduler.reserve_split(preserve, preserve, cutover=True)

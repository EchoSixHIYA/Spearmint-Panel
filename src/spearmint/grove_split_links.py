"""Ephemeral, same-side Mesh preferences for an administrator's split preview."""
import asyncio
import sqlite3

from . import grove_accounts, grove_continuity, grove_voters as voters
from .peer.grove_service_admin import source_grant
from .peer.protocol import PeerError
from .state import StateError


ACTION = 'split_links'
FANOUT = 3


def targets(moving, reports, edges, result, *, retain=False):
    """Prefer public relays outside each node's currently reachable component.

    A hub can accept many connections, but each member initiates at most three.
    A reported address never counts as an edge.
    """
    from .grove_governance import reachable
    relay = {n for n in edges if reports[n]['relay']}
    outgoing = {}
    for name, group in (('moving', moving), ('remaining', edges.keys() - moving)):
        side = result[name]
        blocked = bool(set(side['issues']) & {'isolated', 'quorum'})
        if len(group) < 2 or not (blocked or retain):
            continue
        voters_here = set(side['voters'])
        for node in sorted(group):
            candidates = group - reachable(node, group, edges, relay) if blocked else set()
            ranked = sorted(candidates, key=lambda n: (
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
        async with asyncio.timeout(6):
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

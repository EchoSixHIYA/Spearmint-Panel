"""Read-only voter inventory and split simulation. No signatures or configuration writes."""
import asyncio
from ipaddress import ip_address
import json
import sqlite3
import time
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from . import grove, grove_accounts, grove_availability, grove_continuity, grove_membership
from . import grove_voters as voters, mesh_enrollment
from .peer.credentials import certificate, validate_mesh_leaf
from .peer.protocol import PeerError
from .peer.routing import HOPS
from .state import StateError


Node = Annotated[str, Field(pattern=r'^spm1-[a-f0-9]{64}$')]
CACHE_SECONDS = 15
SURVEY = 'voter-health-v1'


class Preview(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    split: bool = False
    compact: bool = False
    moving: list[Node] = Field(default_factory=list, max_length=64)
    selected: list[Node] | None = Field(default=None, max_length=64)
    refresh: bool = False


def majority(count):
    return count // 2 + 1


def inventory(state):
    """Use the signed directory plus admissions and departures, never the browser's list."""
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        current = grove_continuity.read_anchor(db)
        if current is None:
            raise PeerError('CONFLICT', '此 Grove 尚未启用多数投票。')
        anchor = current[1]
        realm = db.execute('SELECT * FROM grove_realm').fetchone()
        directory = grove.verified('directory', json.loads(realm['manifest']), realm['public_key'])
        nodes = {m['node_id']: m['origin'] for m in grove.members_after_handoff(db, directory['members'])
                 if m['enabled']}
        users = grove_membership.directory(db, realm, directory['users'])
        admins = sum(member.enabled and member.role == 'node_admin' and member.person_id is not None
                     for _, member in users)
        groups = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='grove_service_group'").fetchone():
            for row in db.execute('SELECT definition FROM grove_service_group WHERE realm=? AND definition IS NOT NULL',
                                  (realm['id'],)):
                group = json.loads(row[0])
                groups.append((group['name'], {item['node_id'] for item in group['members']}))
        pending = any(job['status'] == 'pending' for job in voters.jobs(db))
        return {'configuration': voters.current_id(anchor), 'version': anchor.get('_version', 0),
                'checkpoint': voters.digest(voters.checkpoint(state, db)), 'roster': sorted(anchor['voters']),
                'nodes': nodes, 'admins': admins, 'groups': groups, 'pending': pending,
                'current': grove_availability.status(db)['identity_changes']}


def local_report(service, db, direct, relay):
    """Report only an aggregate digest, endpoint class and direct same-Grove links.

    In particular, calling readiness() here would generate a new signing CA.
    """
    local = service.remote.local_id
    current = grove_continuity.read_anchor(db)
    if not current:
        return {'status': 'sync'}
    anchor = current[1]
    active = {row[0]: row[1] for row in db.execute('SELECT node_id,origin FROM grove_member WHERE enabled=1')}
    result = {'node': local, 'configuration': voters.current_id(anchor),
              'direct': sorted(set(direct) & active.keys()), 'relay': relay,
              'checkpoint': voters.digest(voters.checkpoint(service.state, db))}
    if local not in active or not grove_availability.status(db)['identity_changes']:
        return {**result, 'status': 'sync'}
    try:
        voters.require_unlocked(db)
        grove_accounts.require_no_accepted_changes(db)
    except PeerError:
        return {**result, 'status': 'pending'}
    try:
        policy = mesh_enrollment.load_policy(service.state, db=db)
        profile = db.execute('SELECT * FROM mesh_profile').fetchone()
        if (not policy or not profile or policy.realm != anchor['realm_id'] or policy.mesh != profile['mesh_id']
                or set(policy.voters) != set(anchor['voters'])):
            return {**result, 'status': 'mesh'}
        leaf = certificate(profile['local_pem'])
        validate_mesh_leaf(leaf, policy.roots, local)
        if local in policy.voters:
            voter = policy.voters[local]
            if (leaf != voter.leaf or not (service.state.directory / mesh_enrollment.SIGNING_KEY).is_file()
                    or certificate((service.state.directory / mesh_enrollment.SIGNING_CA).read_bytes()) != voter.authority):
                return {**result, 'status': 'mesh'}
            address = voter.address
        else:
            address, _ = voters.voter_endpoint(service.config, policy, profile, active[local])
        return {**result, 'status': 'ready', 'public': ip_address(address).is_global}
    except (OSError, ValueError, TypeError, KeyError, StateError, PeerError):
        return {**result, 'status': 'mesh'}


def checked_report(reply, node, catalog):
    if not isinstance(reply, dict):
        return {'status': 'unknown'}
    if 'survey' not in reply:
        # Older versions answer a history query without the optional survey.
        return {'status': 'upgrade' if 'bootstrap' in reply and 'history' in reply else 'unknown'}
    data = reply['survey']
    if not isinstance(data, dict) or data.get('node') != node:
        return {'status': 'sync'}
    if data.get('configuration') != catalog['configuration'] or data.get('checkpoint') != catalog['checkpoint']:
        return {'status': 'sync'}
    status = data.get('status')
    if status in ('pending', 'mesh', 'sync'):
        return {'status': status}
    direct = data.get('direct')
    if (status != 'ready' or not isinstance(direct, list) or len(direct) > 64
            or not all(isinstance(other, str) for other in direct)
            or type(data.get('relay')) is not bool or type(data.get('public')) is not bool):
        return {'status': 'unknown'}
    return {'status': 'ready', 'public': data['public'], 'relay': data['relay'],
            'direct': sorted((set(direct) & catalog['nodes'].keys()) - {node})}


def links(reports):
    # A path observed through another Grove must not count toward either side.
    return {node: {peer for peer in row.get('direct', ()) if node in reports.get(peer, {}).get('direct', ())}
            for node, row in reports.items() if row['status'] == 'ready'}


def reachable(start, allowed, edges, relay):
    reached = frontier = {start}
    for hop in range(HOPS):
        frontier = {other for node in frontier if not hop or node in relay for other in edges[node]
                    if other in allowed and other not in reached}
        if not frontier:
            break
        reached = reached | frontier
    return reached


def suggest(members, roster, reports, edges):
    ready = members.keys() & edges.keys()
    ranking = sorted(ready, key=lambda n: (n not in roster, not reports[n]['public'], -len(edges[n] & ready), n))
    proposed = []
    used = set()
    for node in ranking:
        if members[node] in used:
            continue
        proposed.append(node)
        used.add(members[node])
        if len(proposed) == voters.MAX_VOTERS:
            break
    count = min(len(proposed), max(voters.MIN_VOTERS, sum(n in roster for n in proposed)))
    if count % 2 == 0 and count < len(proposed):
        count += 1
    return set(proposed[:count])


def evaluate(members, selected, edges, relay, minimum=voters.MIN_VOTERS):
    """Test the proposed electorate with the other side removed from every path."""
    nodes = set(members)
    active = nodes & edges.keys()
    ready = selected & active
    required = majority(len(selected))
    missing = selected - ready
    issues = []
    if not minimum <= len(selected) <= voters.MAX_VOTERS:
        issues.append('size')
    if missing:
        issues.append('unready')
    if len({members[n] for n in selected}) != len(selected):
        issues.append('duplicate_origin')
    paths = {n: reachable(n, active, edges, relay) & ready for n in active}
    votes = max((len(paths[n]) for n in ready), default=0)
    isolated = sorted(n for n in active if len(paths[n]) < required)
    if votes < required:
        issues.append('quorum')
    elif isolated:
        issues.append('isolated')
    # Recalculate when each forwarding node disappears, keeping the same
    # denominator. Two votes behind one relay do not give one-failure tolerance.
    critical = []
    if not issues:
        for lost in sorted(active):
            if not any(len(reachable(n, active - {lost}, edges, relay) & ready) >= required
                       for n in ready - {lost}):
                critical.append(lost)
    return {'members': len(nodes), 'voters': sorted(selected), 'ready': len(ready),
            'votes': votes, 'required': required, 'critical': critical, 'isolated': isolated,
            'unready': sorted(nodes - active), 'issues': issues}


def plan(catalog, reports, request):
    members, roster = catalog['nodes'], set(catalog['roster'])
    moving = set(request.moving)
    if not request.split and (moving or request.selected is not None or request.compact):
        raise PeerError('INVALID_REQUEST', '请先选择分裂预检。')
    for ids in (request.moving, request.selected or []):
        if len(set(ids)) != len(ids) or not set(ids) <= members.keys():
            raise PeerError('INVALID_REQUEST', '存在重复或已离开的节点，请重新选择。')
    edges = links(reports)
    ready = roster & edges.keys()
    required = majority(len(roster))
    result = {'configuration': catalog['configuration'], 'roster': sorted(roster),
              'min_voters': 1 if request.compact else voters.MIN_VOTERS, 'max_voters': voters.MAX_VOTERS,
              'required': required, 'ready': len(ready), 'admins': catalog['admins'],
              'pending': catalog['pending'], 'current': catalog['current'],
              'members': [{'id': n, 'status': reports[n]['status'], 'public': reports[n].get('public', False),
                           'neighbors': len(edges.get(n, ()))}
                          for n in sorted(members)]}
    if not request.split:
        return result
    relay = {n for n in edges if reports[n]['relay']}
    proposed = set(request.selected or [])
    for name, ids in [('remaining', members.keys() - moving), ('moving', moving)]:
        origins = {n: members[n] for n in ids}
        chosen = suggest(origins, roster, reports, edges) if request.selected is None else ids & proposed
        result[name] = evaluate(origins, chosen, edges, relay, result['min_voters'])
    issues = []
    if len(ready) < required or not catalog['current']:
        issues.append('current_quorum')
    if not catalog['admins']:
        issues.append('no_admin')
    if catalog['pending'] or any(r['status'] == 'pending' for r in reports.values()):
        issues.append('pending')
    if result['moving']['unready']:
        issues.append('moving_unready')
    result['groups'] = sorted(name for name, ids in catalog['groups'] if ids & moving and ids & (members.keys() - moving))
    result['issues'] = issues
    result['passed'] = not issues and not result['remaining']['issues'] and not result['moving']['issues']
    return result


class Planner:
    def __init__(self, service):
        self.service = service
        self.lock = asyncio.Lock()
        self.cached = None

    async def collect(self, catalog):
        remote = self.service.remote
        params = {'action': 'history', 'known': {'version': catalog['version'],
                  'configuration': catalog['configuration'], 'survey': SURVEY}}
        slots = asyncio.Semaphore(4)
        reports = {node: {'status': 'unknown'} for node in catalog['nodes']}

        async def read(node):
            if node != remote.local_id and getattr(remote, 'manager', None) and remote.connection_for(node) is None:
                reports[node] = {'status': 'offline'}
                return
            async with slots:
                try:
                    async with asyncio.timeout(3):
                        if node == remote.local_id:
                            reply = await remote.work(self.service.handle, None, params)
                        else:
                            reply = await remote.call(node, voters.METHOD, params)
                    reports[node] = checked_report(reply, node, catalog)
                except (PeerError, OSError, ValueError, KeyError, StateError, sqlite3.Error, TimeoutError):
                    pass

        try:
            async with asyncio.timeout(8):
                await asyncio.gather(*(read(node) for node in reports))
        except TimeoutError:
            pass
        return reports

    async def preview(self, request):
        started = time.monotonic()
        async with self.lock:
            remote = self.service.remote
            catalog = await remote.work(inventory, self.service.state)
            key = (catalog['configuration'], catalog['checkpoint'], catalog['nodes'], catalog['pending'], catalog['current'])
            now = time.monotonic()
            if (not self.cached or self.cached[0] != key or now - self.cached[1] >= CACHE_SECONDS
                    or request.refresh and self.cached[1] < started):
                reports = await self.collect(catalog)
                check = await remote.work(inventory, self.service.state)
                if catalog != check:
                    raise PeerError('CONFLICT', '成员、投票名单或服务组已变更，请重新预检。')
                self.cached = (key, time.monotonic(), reports, int(time.time()))
            result = plan(catalog, self.cached[2], request)
            return {**result, 'checked_at': self.cached[3]}

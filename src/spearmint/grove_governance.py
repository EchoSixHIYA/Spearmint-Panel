"""Read-only inventory and split planning with temporary authenticated Mesh links."""
import asyncio
from collections import Counter
from functools import cache
from ipaddress import ip_address
import json
import sqlite3
import time
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from . import grove, grove_accounts, grove_availability, grove_continuity, grove_membership
from . import grove_voters as voters, mesh_enrollment, grove_split_links
from .peer.credentials import certificate, validate_mesh_leaf
from .peer.protocol import PeerError
from .peer.routing import HOPS
from .state import StateError


Node = Annotated[str, Field(pattern=r'^spm1-[a-f0-9]{64}$')]
CACHE_SECONDS = 15
RECHECK_DELAYS = (.8, 1.6, 2.4, 2.4)
SURVEY_TIMEOUT = 8
REHEARSAL_BUDGET = 22  # plus initial survey, within the wizard's 35s deadline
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


def inventory(state, admin=None):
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
        if admin is not None and not isinstance(admin, str):
            from .peer.outbound import account_admin
            admin = account_admin(db, admin)['grove_user']
            if not admin:
                raise PeerError('DENIED', '请使用 Grove 管理员账号规划分裂。')
        return {'configuration': voters.current_id(anchor), 'version': anchor.get('_version', 0),
                'split_admin': admin if admin and not grove_accounts.device_key(db, admin) else None,
                'checkpoint': voters.digest(voters.checkpoint(state, db)), 'roster': sorted(anchor['voters']),
                'nodes': nodes, 'admins': admins, 'groups': groups, 'pending': pending,
                'current': grove_availability.status(db)['identity_changes']}


def local_report(service, db, direct, relay, split_admin=None):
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
              'rehearsal': getattr(service.remote.manager, 'scheduler', None) is not None,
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
        if isinstance(split_admin, str):
            from . import grove_founding
            users = [u for u in grove_founding.directory(db)[2]
                     if u['id'] == split_admin and u['role'] == 'node_admin']
            result['can_vote'] = bool(users and (users[0].get('device_key')
                                                 or grove_founding.credentials_for(service.state, db, users)))
        manager = service.remote.manager
        if result['rehearsal'] and hasattr(manager, 'dial_targets'):
            result['dial'] = grove_split_links.dial_status(manager, active)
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
    can_vote = data.get('can_vote') if catalog.get('split_admin') else True
    result = {'status': 'ready', 'public': data['public'], 'relay': data['relay'],
              'rehearsal': data.get('rehearsal') is True,
              'can_vote': can_vote if type(can_vote) is bool else None,
              'direct': sorted((set(direct) & catalog['nodes'].keys()) - {node})}
    dial = data.get('dial')
    if (result['rehearsal'] and isinstance(dial, dict) and len(dial) <= 64
            and all(n != node and n in catalog['nodes'] and isinstance(code, str)
                    and code in grove_split_links.DIAL_STATES for n, code in dial.items())):
        result['dial'] = dial
    return result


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


def suggest(members, roster, reports, edges, relay, *, budget=60000, first_fit=False):
    """Find a majority reachable from every member, then prefer surviving a single loss."""
    active = members.keys() & edges.keys()
    eligible = {n for n in active if reports[n].get('can_vote', True) is True}
    ranked = sorted(eligible, key=lambda n: (n not in roster, not reports[n]['public'], -len(edges[n] & active), n))
    unique = {}
    for n in ranked:
        unique.setdefault(members[n], n)
    maximum = min(len(unique), voters.MAX_VOTERS)
    preferred = min(maximum, max(voters.MIN_VOTERS, len(eligible & roster)))
    if preferred % 2 == 0 and preferred < maximum:
        preferred += 1
    fallback = set(list(unique.values())[:preferred])
    if maximum < voters.MIN_VOTERS:
        return fallback, False

    # Represent the reachable candidates as bits. Distinct voters with the same
    # origin are alternatives, and cannot count as two independent votes.
    bits = {node: 1 << i for i, node in enumerate(ranked)}
    @cache
    def path(node, lost=None):
        return sum(bits[n] for n in reachable(node, active - {lost}, edges, relay) & eligible)

    constraints = sorted({path(n) for n in active}, key=int.bit_count)
    # Disjoint reachable sets cannot both contain a strict majority.
    if any(a & b == 0 for a in constraints for b in constraints):
        return fallback, False
    best, losses, limited = None, len(active) + 1, False
    # Removing one voter from an even roster also lowers its majority by one.
    # Every feasible even roster >= 4 therefore has a feasible odd subset.
    sizes = sorted(range(voters.MIN_VOTERS, maximum + 1, 2), key=lambda k: (abs(k-preferred), k))
    for size in sizes:
        need = majority(size)
        remaining = budget if best is None else min(budget, 1024)
        used = set()
        chosen = []

        def search(index, mask):
            nonlocal best, losses, remaining, limited
            left = size - len(chosen)
            available = ~((1 << index) - 1)
            if any((m & mask).bit_count() + min(left, (m & available).bit_count()) < need
                   for m in constraints):
                return False
            if not left:
                if first_fit:
                    best = set(chosen)
                    return True
                failures = 0
                for lost in sorted(active):
                    if not any((path(n, lost) & mask).bit_count() >= need for n in chosen if n != lost):
                        failures += 1
                        if failures >= losses:
                            return False
                best, losses = set(chosen), failures
                remaining = min(remaining, 1024)
                return not failures
            for i in range(index, len(ranked) - left + 1):
                if not remaining:
                    limited = True
                    break
                remaining -= 1
                node = ranked[i]
                if members[node] in used:
                    continue
                used.add(members[node])
                chosen.append(node)
                if search(i+1, mask | bits[node]):
                    return True
                chosen.pop()
                used.remove(members[node])
            return False

        if search(0, 0):
            break
    return best or fallback, limited and best is None


def alternatives(members, moving, roster, reports, edges, relay, minimum):
    """Only offer single moves verified against the same two induced graphs."""
    candidates = []
    for node in sorted(members, key=lambda n: (-len(edges[n]), n)):
        changed = moving ^ {node}
        sides = (members.keys() - changed, changed)
        if any(len(ids) < minimum for ids in sides):
            continue
        for ids in sides:
            origins = {n: members[n] for n in ids}
            selected, _ = suggest(origins, roster, reports, edges, relay, first_fit=True, budget=512)
            eligible = sum(reports[n].get('can_vote', True) is not False for n in ids)
            if (len(selected) < max(minimum, min(eligible, voters.MIN_VOTERS))
                    or any(len(reachable(n, ids, edges, relay) & selected) < majority(len(selected)) for n in ids)):
                break
        else:
            candidates.append(node)
            if len(candidates) == 3:
                break
    return candidates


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
                           'can_vote': reports[n].get('can_vote', True),
                           'neighbors': len(edges.get(n, ()))}
                          for n in sorted(members)]}
    if not request.split:
        return result
    relay = {n for n in edges if reports[n]['relay']}
    proposed = set(request.selected or [])
    for name, ids in [('remaining', members.keys() - moving), ('moving', moving)]:
        origins = {n: members[n] for n in ids}
        limited = False
        if request.selected is None:
            chosen, limited = suggest(origins, roster, reports, edges, relay)
        else:
            chosen = ids & proposed
        minimum = result['min_voters']
        unavailable = sorted(n for n in ids & edges.keys() if reports[n].get('can_vote', True) is False)
        unknown = sorted(n for n in ids & edges.keys() if reports[n].get('can_vote', True) is None)
        if request.selected is None:
            # Never silently shrink a regular side to bypass a failed quorum.
            minimum = max(minimum, min(len(origins)-len(unavailable), voters.MIN_VOTERS))
        side = evaluate(origins, chosen, edges, relay, minimum)
        if (chosen.intersection(unavailable + unknown)
                or request.selected is None and len(chosen) < minimum and (unavailable or unknown)):
            side['issues'].append('login')
        side['unavailable'] = unavailable
        side['unknown'] = unknown
        side['minimum'] = minimum
        side['limited'] = limited
        side['disconnected'] = sorted(n for n in ids & edges.keys() if len(ids) > 1 and not edges[n] & ids)
        result[name] = side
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
    result['passed'] = not issues and all(not result[s]['unready'] and not result[s]['issues']
                                          for s in ('remaining', 'moving'))
    result['alternatives'] = []
    if (request.selected is None and not issues and not result['passed'] and moving and moving != members.keys()
            and not result['remaining']['unready']):
        result['alternatives'] = alternatives(members, moving, roster, reports, edges, relay, result['min_voters'])
    # Bind confirmation to the reviewed membership, voter rosters and risks.
    # Heartbeat timestamps and harmless changes in path length do not count.
    result['review'] = voters.digest([catalog['configuration'], catalog.get('checkpoint'), sorted(members),
                                      sorted(moving), result['groups'],
                                      *[(result[s]['voters'], result[s]['critical']) for s in ('moving', 'remaining')]])
    return result


class Planner:
    def __init__(self, service):
        self.service = service
        self.lock = asyncio.Lock()
        self.cached = None
        self.rehearsed = None
        self.attempts = Counter()

    async def collect(self, catalog):
        remote = self.service.remote
        params = {'action': 'history', 'known': {'version': catalog['version'],
                  'configuration': catalog['configuration'], 'survey': SURVEY}}
        if catalog['split_admin']:
            params['known']['split_admin'] = catalog['split_admin']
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
            async with asyncio.timeout(SURVEY_TIMEOUT):
                await asyncio.gather(*(read(node) for node in reports))
        except TimeoutError:
            pass
        return reports

    async def resurvey(self, catalog, admin, key):
        reports = await self.collect(catalog)
        if catalog != await self.service.remote.work(inventory, self.service.state, admin):
            self.cached = None
            raise PeerError('CONFLICT', '成员、投票名单或服务组已变更，请重新预检。')
        self.cached = (key, time.monotonic(), reports, int(time.time()))
        return reports

    async def rehearse(self, catalog, request, admin, identity, key, result):
        reports = self.cached[2]
        moving = set(request.moving)
        if (not moving or moving >= catalog['nodes'].keys() or result['issues']
                or any(row['status'] != 'ready' for row in reports.values())):
            return result
        # Renew only while a matching wizard stays open. At final confirmation
        # protect established links even if another panel ran the first preview.
        retain = identity is not None or self.rehearsed == (key, moving)
        if result['passed'] and not retain:
            return result
        if self.rehearsed != (key, moving):
            self.attempts.clear()
        accepted, unconfirmed, unsupported = set(), set(), set()

        def candidates():
            requests = grove_split_links.targets(moving, reports, links(reports), result,
                                                 retain=retain, attempts=self.attempts)
            for node in list(requests):
                if not reports[node].get('rehearsal'):
                    unsupported.add(node)
                    del requests[node]
            return requests

        def untried(requests):
            return any((node, other) not in self.attempts for node, (dial, _) in requests.items()
                       if node not in unconfirmed for other in dial)

        async def reserve(requests):
            confirmed = await grove_split_links.schedule(self.service, catalog, moving, requests, admin, identity)
            unconfirmed.update(requests.keys() - confirmed)
            unconfirmed.difference_update(confirmed)
            accepted.update(confirmed)
            if confirmed:
                self.rehearsed = (key, moving)
                self.attempts.update((node, other) for node in confirmed for other in requests[node][0])

        # Bound the entire rehearsal, including further surveys, within the
        # browser's request deadline. A later refresh continues this partition.
        deadline = time.monotonic() + REHEARSAL_BUDGET
        requests = candidates()
        await reserve(requests)
        probing = any(requests[n][0] for n in accepted)
        more = False
        if probing and not result['passed']:
            for index, delay in enumerate(RECHECK_DELAYS):
                if index and time.monotonic() + delay + SURVEY_TIMEOUT > deadline:
                    break
                await asyncio.sleep(delay)
                reports = await self.resurvey(catalog, admin, key)
                result = await asyncio.to_thread(plan, catalog, reports, request)
                if (result['passed'] or result['issues']
                        or any(row['status'] != 'ready' for row in reports.values())):
                    more = False
                    break
                requests = candidates()
                more = untried(requests)
                # Try another batch in this preview when time permits. Keep
                # established links reserved and always survey again afterwards.
                if (more and index == 1 and index + 1 < len(RECHECK_DELAYS)
                        and time.monotonic() + grove_split_links.SCHEDULE_TIMEOUT
                        + RECHECK_DELAYS[index+1] + SURVEY_TIMEOUT < deadline):
                    await reserve(requests)
        info = {'scheduled': len(accepted), 'unconfirmed': sorted(unconfirmed), 'unsupported': sorted(unsupported)}
        if not result['passed']:
            info['more'] = more
            info['probing'] = probing
            info['problems'] = grove_split_links.diagnostics(moving, reports, result, self.attempts)
        result['rehearsal'] = info
        return result

    async def preview(self, request, admin=None, *, identity=None):
        # Coalesce overlapping refreshes, but always recheck an existing
        # snapshot, even when the Windows clock hasn't advanced yet.
        previous = self.cached
        async with self.lock:
            remote = self.service.remote
            catalog = await remote.work(inventory, self.service.state, admin)
            key = (catalog['configuration'], catalog['checkpoint'], catalog['nodes'], catalog['pending'],
                   catalog['current'], catalog['split_admin'])
            now = time.monotonic()
            if (identity is not None or not self.cached or self.cached[0] != key or now - self.cached[1] >= CACHE_SECONDS
                    or request.refresh and self.cached is previous):
                await self.resurvey(catalog, admin, key)
            result = await asyncio.to_thread(plan, catalog, self.cached[2], request)
            if (request.split and
                    (identity is not None or (admin is not None and not isinstance(admin, str)))):
                result = await self.rehearse(catalog, request, admin, identity, key, result)
            return {**result, 'checked_at': self.cached[3]}

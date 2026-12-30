"""Bounded, loop-free routing of typed graft requests. No foreign Mesh credentials."""
import asyncio
from hashlib import sha256
from time import monotonic

from . import grove
from .peer import graft_transport as wire
from .peer.grove_service_admin import require_member
from .peer.observations import DIRECTIONS
from .peer.protocol import NODE_ID, RANDOM_ID, PeerError, matches

MAX_DEPTH = 8
MAX_NODES = 512
SERVICE = {'catalog', 'status', 'actions', 'submit', 'receipt', 'logs', 'host', 'detail'}
WORKSPACE = {'host', 'detail', 'edit', 'remove', 'handoff', 'mode', 'config-read', 'config-save'}
SETUP = {'kinds', 'candidates', 'register', 'manage', 'running', 'inspect', 'take-over', 'create',
         'host-access', 'host-authorize', 'host-authorization-status'}
DEPLOY = {'capabilities', 'list', 'begin', 'write', 'launch', 'status', 'cancel', 'history', 'edit-command',
          'clone-plan', 'clone-open', 'clone-read', 'clone-status', 'clone-close'}
TERMINAL = {'open', 'close', 'exchange', 'files'}


def check(condition):
    if not condition:
        raise PeerError('DENIED', '此操作仅限本 Grove。')


def scope(action):
    check(isinstance(action, str))
    if action in SERVICE:
        return 'service-control'
    if action in WORKSPACE or action == 'profile':
        return 'services'
    group, _, verb = action.partition('.')
    check(verb in {'setup': SETUP, 'deploy': DEPLOY, 'terminal': TERMINAL}.get(group, ()))
    return {'setup': 'services', 'deploy': 'deployment', 'terminal': 'terminal'}[group]


def managed(row):
    # Both individually signed codes must explicitly grant transitive node management.
    return all(row[key].startswith('SPG2.') for key in ('own_code', 'peer_code'))


def validate_request(params):
    scope(params.get('action'))
    check(isinstance(params.get('body'), dict) and matches(NODE_ID, params.get('target')))


def token(*parts):
    return sha256(grove.encoded(parts)).hexdigest()[:32]


def trail(value):
    check(isinstance(value, list) and len(value) < MAX_DEPTH and all(
        isinstance(hop, list) and len(hop) == 2 and all(matches(RANDOM_ID, v) for v in hop) for hop in value))
    check(len(set(h[0] for h in value)) == len(value))
    return value


def path_directions(path, values):
    # One slot per hop, relative to its first endpoint. Never shift partial
    # evidence onto a different hop when mixing versions.
    count = max(0, len(path) - 1)
    if not isinstance(values, list) or len(values) != count:
        return [None] * count
    return [v if v in DIRECTIONS else None for v in values]


def mesh_directions(statuses, path):
    def report(start, end):
        return next((o.get('dial_direction') for o in statuses.get(end, {}).get('observations', ())
                     if o['observer_node_id'] == start and o['method'] == 'direct'
                     and o['remaining_seconds'] > 0), None)

    def direction(start, end):
        if start == path[0]:
            peer = statuses.get(end, {})
            if peer.get('status') != 'online':
                return None
            if peer.get('dial_direction') in DIRECTIONS:
                return peer['dial_direction']
            return {start: 'outbound', end: 'inbound'}.get(peer.get('initiator_node_id'))
        a, b = report(start, end), report(end, start)
        if 'both' in (a, b):
            return 'both'
        if a == b:  # no report or conflicting claims
            return None
        return a or {'inbound': 'outbound', 'outbound': 'inbound'}.get(b)

    return [direction(a, b) for a, b in zip(path, path[1:])]


class Routes:
    def init_routes(self):
        self.branches = {}
        self.closed_channels = {}
        self.cleanups = set()

    def disconnected(self, link, connection):
        self.prune(link)
        for key in list(self.branches):
            if key[:2] == (link, connection):
                self.schedule_release(key)

    def schedule_release(self, key):
        children = self.branches.pop(key, None)
        if children is None:
            return
        link, connection, parent = key
        channel = token(link, connection, parent)
        self.mark_closed(link, channel)
        task = asyncio.create_task(self.release(link, channel, children))
        self.cleanups.add(task)
        task.add_done_callback(self.cleanups.discard)

    def mark_closed(self, link, channel):
        now = monotonic()
        self.closed_channels = {k: v for k, v in self.closed_channels.items() if v > now}
        # Outlives any in-flight RPC, including a late open racing the disconnect.
        self.closed_channels[link, channel] = now + 120

    async def close_local(self, link, channel):
        self.mark_closed(link, channel)
        if terminals := getattr(self.remote, 'terminals', None):
            await asyncio.to_thread(terminals.disconnect_graft, link, channel)
        if deployments := getattr(self.remote, 'service_deployments', None):
            await asyncio.to_thread(deployments.disconnect_graft, link, channel)

    async def release(self, link, channel, children):
        async def drop(node, onward, expected):
            try:
                if node == self.local:
                    if onward:
                        await self.close_next(onward, expected, channel)
                    else:
                        await self.close_local(link, channel)
                else:
                    await self.remote.call(node, wire.METHOD, {'op': 'release', 'id': link,
                        'channel': channel, 'next': onward, 'expected': expected}, diagnostic=True)
            except (PeerError, OSError, TimeoutError):
                # Disconnected terminals also have a short, target-enforced lease.
                pass
        await asyncio.gather(*(drop(*child) for child in children))

    async def close_next(self, link, expected, channel):
        session = self.transport.channels.get(link)
        if session and session.connection_id == expected:
            await self.forward(link, {'op': 'release', 'parent': channel}, expected)

    def verify_relay(self, pair, params):
        from .grove_grafts import approved
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            require_member(db, self.local, pair)
            if params['op'] == 'release':
                from .graft_access import resolve
                row = resolve(db, params['id'])
            else:
                row = approved(db, self.local, params['id'])
                check(managed(row) and params.get('generation') == row['generation'])
            check(row and row['gateway'] == pair.node_id)

    async def relay_rpc(self, pair, params):
        await self.remote.work(self.verify_relay, pair, params)
        link, onward = params['id'], params.get('next')
        if params['op'] == 'release':
            channel = params.get('channel')
            check(matches(RANDOM_ID, channel))
            if onward:
                await self.close_next(onward, params.get('expected'), channel)
            else:
                await self.close_local(link, channel)
            return {}
        check(matches(RANDOM_ID, onward) and onward != link)
        return await self.next_bridge(onward, params['command'], params.get('expected'))

    def bridge_snapshot(self, link, result, session):
        # The outgoing gateway owns this hop. Ignore claims about it from across the bridge.
        return {'nodes': result.get('nodes'), 'name': result.get('name'),
                'connection': session.connection_id, 'rtt_ms': session.rtt_ms,
                'bridge_direction': self.transport.directions.get(link)}

    async def next_bridge(self, onward, command, expected):
        check(isinstance(command, dict) and command.get('op') in ('snapshot', 'work'))
        if command['op'] == 'work':
            validate_request(command)
            check(matches(RANDOM_ID, expected))
        binding = self.transport.bindings.get(onward)
        check(binding and all(c.get('management') == 2 for c in binding[:2]))
        result, session = await self.forward(onward, command, expected)
        if command['op'] == 'snapshot':
            return self.bridge_snapshot(onward, result, session)
        return result

    async def relay(self, link, generation, row, command, expected=None):
        check(managed(row) and row['id'] != link and row['enabled'])
        if row['gateway'] == self.local:
            return await self.next_bridge(row['id'], command, expected)
        return await self.remote.call(row['gateway'], wire.METHOD, {'op': 'relay', 'id': link,
            'generation': generation, 'next': row['id'], 'command': command, 'expected': expected}, diagnostic=True)

    async def expand(self, link, generation, local, params, realm):
        visited = params.get('visited', [])
        budget = params.get('budget', 32)
        check(isinstance(visited, list) and len(visited) <= MAX_DEPTH and all(
            isinstance(v, str) and v.startswith('grv1-') and len(v) <= 128 for v in visited)
            and type(budget) is int and 0 <= budget <= 32 and realm not in visited)
        if len(visited) >= MAX_DEPTH or not budget:
            return
        visited = [*visited, realm]
        roots = {item['node_id']: item for item in local['nodes']}
        # Budget logical branches, never multiply the tree by the number of standby paths.
        groups = {}
        for row in await self.remote.work(self.rows):
            if (row['enabled'] and row['id'] != link and managed(row) and row['dialable']
                    and roots.get(row['gateway'], {}).get('path')
                    and wire.inspect_code(row['peer_code'], fresh=False)['realm'] not in visited):
                groups.setdefault(row['parent'], []).append(row)
        rows = list(groups.values())[:budget]

        async def branch(row):
            try:
                result = await self.relay(link, generation, row, {'op': 'snapshot', 'visited': visited,
                                          'budget': budget // len(rows) - 1})
                foreign = wire.inspect_code(row['peer_code'], fresh=False)
                bridge = roots[row['gateway']]
                return self.project(result, foreign, bridge['path'], bridge.get('rtt_ms'), row['id'],
                                    bridge.get('path_directions'))
            except (PeerError, KeyError, ValueError, TypeError, IndexError, TimeoutError):
                return []
        async def reachable(paths):
            for row in sorted(paths, key=lambda p: p['gateway'] != self.local):
                if result := await branch(row):
                    return result
            return []
        candidates = await asyncio.gather(*(reachable(paths) for paths in rows))
        seen = set(roots)
        for item in sorted((i for group in candidates for i in group), key=self.order):
            if item['node_id'] not in seen and item['realm'] not in visited and len(seen) < MAX_NODES:
                local['nodes'].append(item)
                seen.add(item['node_id'])

    @staticmethod
    def order(item):
        return (not item['path'], len(item['via']), len(item['path']), item['node_id'])

    @staticmethod
    def project(result, other, prefix, latency, link, prefix_directions=None):
        directions = path_directions(prefix, prefix_directions)
        bridge = result.get('bridge_direction')
        directions.append(bridge if bridge in DIRECTIONS else None)
        nodes = result['nodes']
        check(isinstance(nodes, list) and len(nodes) <= MAX_NODES and matches(RANDOM_ID, result['connection']))
        ids = {i['node_id'] for i in nodes}
        check(len(ids) == len(nodes) and other['node'] in ids and all(matches(NODE_ID, n) for n in ids))
        projected = []
        for item in nodes:
            node, path, profile = item['node_id'], item['path'], item['profile']
            route = trail(item.get('via', []))
            check(isinstance(path, list) and isinstance(profile, dict) and (not path or
                path[0] == other['node'] and path[-1] == node and len(set(path)) == len(path) and set(path) <= ids))
            if node in prefix or set(path).intersection(prefix):
                continue
            realm = item['realm'] if route else other['realm']
            name = item['name'] if route else result.get('name') or other['name']
            check(isinstance(realm, str) and realm.startswith('grv1-') and len(realm) <= 128 and
                  isinstance(name, str) and 1 <= len(name) <= 40 and name.isprintable())
            profile = {k: v[:80] for k, v in profile.items() if k in ('note', 'icon', 'node_type') and isinstance(v, str)}
            rtt = [latency, result.get('rtt_ms'), item.get('rtt_ms')]
            samples = [v for v in rtt if type(v) in (float, int) and 0 <= v <= 1_000_000]
            projected.append({'node_id': node, 'path': prefix + path if path else [], 'profile': profile,
                'path_directions': directions + path_directions(path, item.get('path_directions')) if path else [],
                'realm': realm, 'name': name, 'via': [[link, result['connection']], *route],
                'rtt_ms': round(sum(samples), 1) if samples and path else None})
        return projected

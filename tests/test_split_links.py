import asyncio
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from test_grove_transition import split_fixture
from test_grove_governance import scenario
from spearmint import grove_governance as governance, grove_split_links as rehearsal, grove_transition
from spearmint.peer.neighbors import Neighbors
from spearmint.peer.manager import PeerManager
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError
from spearmint.peer.services import PeerServices


class Candidates(unittest.TestCase):
    def test_preview_finds_fourth_bridge_without_moving_a_personal_relay(self):
        ids, catalog, reports = scenario(13)
        work, sites = set(ids[6:]), {ids[6], ids[8]}
        local = work - sites
        bridge = ids[-1]
        for node in ids:
            reports[node].update(rehearsal=True, dial={})
        for node in work:
            reports[node].update(public=node in sites, direct=ids[:2] + sorted(
                (sites if node in sites else local) - {node}))
        # LAN -> public times out. Only a later candidate in the reverse
        # direction leads to a real session, not either of the external relays.
        for node in sites:
            reports[node]['dial'] = dict.fromkeys(local, 'candidate')
        for node in local:
            reports[node]['dial'] = dict.fromkeys(sites, 'tls_timeout')
        request = governance.Preview(split=True, moving=sorted(work), compact=True)
        planner = governance.Planner(None)
        planner.cached = (None, 0, reports, 0)
        batches = []

        async def schedule(service, directory, moving, requests, actor, identity):
            self.assertEqual(moving, work)
            batches.append(requests)
            for node, (dial, peers) in requests.items():
                self.assertLessEqual(len(dial), rehearsal.FANOUT)
                self.assertTrue(set(dial) <= set(peers) <= work - {node})
                if node == ids[6] and bridge in dial:
                    reports[node]['direct'].append(bridge)
                    reports[bridge]['direct'].append(node)
            return set(requests)

        initial = governance.plan(catalog, reports, request)
        self.assertFalse(initial['passed'])
        with patch.object(governance, 'RECHECK_DELAYS', (0, 0, 0)), \
                patch.object(planner, 'resurvey', return_value=reports), \
                patch.object(rehearsal, 'schedule', schedule):
            result = asyncio.run(planner.rehearse(catalog, request, None, None, 'key', initial))
        self.assertEqual(len(batches), 2)
        self.assertNotIn(bridge, batches[0][ids[6]][0])
        self.assertIn(bridge, batches[1][ids[6]][0])
        self.assertTrue(result['passed'], result)
        self.assertEqual(result['moving']['members'], 7)
        self.assertEqual(result['remaining']['members'], 6)

    def test_only_real_dial_directions_and_coarse_errors_are_reported(self):
        ids, catalog, reports = scenario(13)
        work = set(ids[6:])
        web, server, pc = ids[6:9]
        for n in work:
            reports[n].update(dial={}, rehearsal=True)
            if n in (web, server):
                reports[n]['direct'] = ids[:2]
        reports[pc]['dial'] = {web: 'tls_timeout'}
        result = governance.plan(catalog, reports, governance.Preview(split=True, moving=sorted(work)))
        requests = rehearsal.targets(work, reports, governance.links(reports), result)
        self.assertEqual(set(requests), {pc, web})
        self.assertEqual(requests[pc][0], [web])
        self.assertEqual(requests[web], ([], [pc]))
        problems = rehearsal.diagnostics(work, reports, result, {(pc, web)})
        self.assertEqual(problems, [dict(node=web, source=pc, target=web, reason='tls_timeout'),
                                    dict(node=server, reason='no_endpoint')])
        self.assertFalse(result['passed'])
        catalog['checkpoint'] = 'checkpoint'
        survey = dict(reports[pc], node=pc, configuration=catalog['configuration'], checkpoint='checkpoint')
        for bad in [{web: ['candidate']}, {pc: 'failed'}, {'outsider': 'candidate'}, {web: 'raw error'}]:
            self.assertNotIn('dial', governance.checked_report({'survey': dict(survey, dial=bad)}, pc, catalog))
        self.assertEqual(governance.checked_report({'survey': survey}, pc, catalog)['dial'], {web: 'tls_timeout'})

    def test_refresh_rotates_legacy_candidates_without_calling_an_old_member(self):
        ids, catalog, reports = scenario(13)
        work = set(ids[6:])
        origin = ids[6]
        for node in ids:
            reports[node]['rehearsal'] = node == origin
        reports[origin]['direct'] = ids[:2]
        request = governance.Preview(split=True, moving=sorted(work), compact=True)
        planner = governance.Planner(None)
        planner.cached = (None, 0, reports, 0)
        batches = []

        async def schedule(service, directory, moving, requests, actor, identity):
            self.assertEqual(set(requests), {origin})
            batches.append(set(requests[origin][0]))
            return {origin}

        initial = governance.plan(catalog, reports, request)
        with patch.object(governance, 'RECHECK_DELAYS', (0,)), \
                patch.object(planner, 'resurvey', return_value=reports), \
                patch.object(rehearsal, 'schedule', schedule):
            async def refresh(key):
                return await planner.rehearse(catalog, request, None, None, key, initial)
            first = asyncio.run(refresh('same'))
            self.assertTrue(first['rehearsal']['more'])
            self.assertEqual(set(first['rehearsal']['unsupported']), work - {origin})
            second = asyncio.run(refresh('same'))
            self.assertFalse(second['rehearsal']['more'])
            self.assertFalse(second['passed'])
            self.assertEqual(batches[0] | batches[1], work - {origin})
            self.assertFalse(batches[0] & batches[1])
            self.assertTrue(asyncio.run(refresh('changed'))['rehearsal']['more'])
            self.assertEqual(batches[0], batches[2])

    def test_shortcut_can_extend_four_hop_reach_from_either_direction(self):
        ids, catalog, reports = scenario(10)
        work = set(ids[4:])
        for i in range(4, 10):
            reports[ids[i]].update(direct=ids[i-1:i] + ids[i+1:i+2], dial={})
        reports[ids[7]]['dial'] = {ids[5]: 'candidate'}
        request = governance.Preview(split=True, moving=sorted(work), selected=ids[:3]+ids[-1:], compact=True)
        result = governance.plan(catalog, reports, request)
        self.assertFalse(result['passed'])
        requests = rehearsal.targets(work, reports, governance.links(reports), result)
        self.assertEqual(requests[ids[7]][0], [ids[5]])
        reports[ids[5]]['direct'].append(ids[7])
        reports[ids[7]]['direct'].append(ids[5])
        self.assertTrue(governance.plan(catalog, reports, request)['passed'])

    def test_ingress_enrollment_needs_an_independent_destination(self):
        manager = PeerManager(SimpleNamespace(directory=Path()), 'local')
        pair = SimpleNamespace(node_id='web', legacy=False, ingress_only=True, source_observed=True,
                               source_ip='192.0.2.1', port=8766)
        manager.admitted = {'web': pair}
        manager.automatic_members = {'web'}
        self.assertEqual(manager.dial_targets(pair), ())
        manager.endpoints['web'] = (('192.0.2.2', 8766),)
        manager.states['web'] = {'status': 'reconnecting',
                                 'detail': 'SSL handshake is taking longer than 3 seconds: aborting the connection'}
        self.assertEqual(manager.dial_targets(pair), manager.endpoints['web'])
        self.assertEqual(rehearsal.dial_status(manager, {'web'}), {'web': 'tls_timeout'})
        pair.source_observed = False
        self.assertEqual(manager.dial_targets(pair), ())
        self.assertEqual(rehearsal.dial_status(manager, {'web'}), {})

    def test_two_public_work_servers_reachable_only_through_personal_relays(self):
        ids, catalog, reports = scenario(13)
        work = set(ids[6:])
        sites = {ids[6], ids[8]}
        for node in work:
            reports[node]['public'] = node in sites
            if node in sites:
                reports[node]['direct'] = ids[:2]
            else:
                reports[node]['direct'] = sorted(set(reports[node]['direct']) - sites)
        request = governance.Preview(split=True, moving=sorted(work), compact=True)
        result = governance.plan(catalog, reports, request)
        self.assertFalse(result['passed'])
        self.assertEqual(set(result['moving']['disconnected']), sites)
        requests = rehearsal.targets(work, reports, governance.links(reports), result)
        self.assertEqual(requests.keys(), work)
        for node in work - sites:
            self.assertEqual(set(requests[node][0]), sites)
        for node in sites:
            self.assertTrue(sites - {node} <= set(requests[node][0]))
        for node, (dial, _) in requests.items():
            for peer in dial:
                reports[node]['direct'].append(peer)
                reports[peer]['direct'].append(node)
        self.assertTrue(governance.plan(catalog, reports, request)['passed'])

    def test_public_same_side_relays_first_with_bounded_dials(self):
        ids, catalog, reports = scenario(64)
        moving = set(ids[4:])
        for n in moving:
            reports[n].update(direct=ids[:4], rehearsal=True)
        result = governance.plan(catalog, reports, governance.Preview(split=True, moving=sorted(moving)))
        requests = rehearsal.targets(moving, reports, governance.links(reports), result)
        self.assertEqual(requests.keys(), moving)
        for n, (dial, peers) in requests.items():
            self.assertEqual(len(dial), 3)
            self.assertTrue(all(reports[p]['public'] for p in dial))
            self.assertTrue(set(dial) <= set(peers) <= moving - {n})
            for p in dial:
                self.assertIn(n, requests[p][1])


class SplitLinks(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.f = f = split_fixture(Path(temp.name))
        self.ids = ids = [st.identity()[0] for st in f.all_states]
        self.moving = {ids[i] for i in (0, 3, 4)}
        self.request = governance.Preview(split=True, moving=sorted(self.moving), compact=True)
        self.planner = f.service().planner
        self.links = {}
        for local, service in f.services.items():
            remote = service.remote
            manager = remote.manager
            manager.local_id = local
            manager.admitted = {n: link.pair for n, link in manager.neighbors.items()}
            manager.scheduler = Neighbors(manager)
            self.links[local] = manager.neighbors.copy()
            if local in self.moving:
                for peer in self.moving - {local}:
                    del manager.neighbors[peer]

            async def call(node, method, params, _local=local, old=remote.call, **kwargs):
                if params['action'] != rehearsal.ACTION:
                    return await old(node, method, params, **kwargs)
                target = f.services[node]
                with target.state.connect(read_only=True) as db:
                    pair = configured(db, _local)
                return await PeerServices.dispatch(SimpleNamespace(voter_service=target), pair, method, params, None)
            remote.call = call

    def manager(self, n):
        return self.f.services[n].remote.manager

    def connect(self, *, both):
        for n in self.moving:
            for p in self.manager(n).scheduler.split_dials:
                self.assertIn(n, self.manager(p).scheduler.split_peers)
                if both or p > n:
                    self.manager(n).neighbors[p] = self.links[n][p]

    def test_normal_admin_preview_verifies_both_directions_and_rechecks_majority(self):
        original = self.planner.collect
        surveys = []

        async def collect(catalog):
            if surveys:
                self.connect(both=len(surveys) > 1)
            reports = await original(catalog)
            surveys.append(governance.links(reports))
            return reports

        with patch.object(governance, 'RECHECK_DELAYS', (0, 0)), patch.object(self.planner, 'collect', collect):
            result = asyncio.run(self.planner.preview(self.request, self.f.login()))
        self.assertEqual(result.get('rehearsal'), {'scheduled': 3, 'unconfirmed': [], 'unsupported': []}, result)
        self.assertEqual(len(surveys), 3)
        for n in self.moving:
            self.assertFalse(surveys[1][n] & self.moving)
            self.assertEqual(surveys[2][n] & self.moving, self.moving - {n})
        self.assertTrue(result['passed'], result)
        for n in set(self.ids) - self.moving:
            self.assertFalse(self.manager(n).scheduler.split_peers)

    def test_no_false_success_from_rpc_ack_or_public_address(self):
        with patch.object(governance, 'RECHECK_DELAYS', (0,)):
            result = asyncio.run(self.planner.preview(self.request, self.f.login()))
        self.assertEqual(result['rehearsal']['scheduled'], 3)
        self.assertFalse(result['passed'])
        self.assertEqual(set(result['moving']['disconnected']), self.moving)

    def test_renewal_and_real_split_keep_only_verified_same_side_neighbors(self):
        actor = self.f.login()
        self.request.refresh = True
        with patch.object(governance, 'RECHECK_DELAYS', (0,)):
            asyncio.run(self.planner.preview(self.request, actor))
        self.connect(both=True)
        source = self.manager(self.ids[0]).scheduler
        source.split_until -= 35
        old_deadline = source.split_until
        result = asyncio.run(self.planner.preview(self.request, actor))
        self.assertTrue(result['passed'])
        self.assertGreater(source.split_until, old_deadline)
        self.assertFalse(source.split_dials)
        request = grove_transition.Split(configuration=result['configuration'], moving=self.request.moving,
            compact=True, name='Work', selected=result['moving']['voters'] + result['remaining']['voters'],
            confirm=True, review=result['review'])
        receipt = asyncio.run(grove_transition.coordinate(self.f.service(), request, self.f.identity))
        self.assertFalse(receipt['waiting'])
        for state in self.f.all_states:
            node = state.identity()[0]
            manager = self.manager(node)
            job = grove_transition.tick(state, now=receipt['at'] - 1)
            rehearsal.protect_cutover(manager, job)
            same_side = self.moving if node in self.moving else set(self.ids) - self.moving
            self.assertEqual(manager.scheduler.split_dials, same_side - {node})
            grove_transition.tick(state, now=receipt['at'] + 1)
            self.assertEqual(governance.inventory(state)['nodes'].keys(), same_side)

    def test_unsupported_members_and_unconfirmed_requests_do_not_count_as_links(self):
        actor = self.f.login()
        for node in self.moving:
            self.manager(node).scheduler = None
        self.request.refresh = True
        result = asyncio.run(self.planner.preview(self.request, actor))
        self.assertFalse(result['passed'])
        self.assertEqual(result['rehearsal']['unsupported'], sorted(self.moving))
        self.manager(self.ids[0]).scheduler = Neighbors(self.manager(self.ids[0]))
        with patch.object(self.f.service(), 'rpc', side_effect=TimeoutError):
            result = asyncio.run(self.planner.preview(self.request, actor))
        self.assertEqual(result['rehearsal']['unconfirmed'], [self.ids[0]])
        self.assertFalse(result['passed'])

    def test_live_mesh_session_can_be_opened_during_preview_without_a_fixed_address(self):
        client, server = self.ids[0], self.ids[3]
        self.request.moving = [client, server]

        def loopback(local, other, port):
            service = self.f.services[local]
            manager = PeerManager(service.state, local)
            with service.state.connect(write=True) as db:
                db.execute('DELETE FROM peer_neighbor WHERE node_id=?', (other,))
                db.execute('UPDATE mesh_profile SET discovery=1')
                db.execute('INSERT INTO peer_network VALUES (?,?,?)', (other, '127.0.0.1/32', port))
            manager.pairs, _, manager.networks, *_ = manager.read_members()
            manager.admitted = manager.admit(manager.pairs, {})
            manager.use_system_egress = True
            manager.scheduler = Neighbors(manager)
            manager.scheduler.held[other] = manager.scheduler.clock() + 30
            service.remote.manager = manager
            pair = manager.admitted[other]
            self.assertIsNone(pair.fixed_source_ip)
            self.assertFalse(manager.scheduler.allow_dial(pair))
            return manager, manager.contexts(pair)

        async def run():
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                listener.listen()
                listener.setblocking(False)
                port = listener.getsockname()[1]
                a, (_, client_tls) = loopback(client, server, port)
                b, (server_tls, _) = loopback(server, client, port)
                a.endpoints[server] = (('127.0.0.1', port),)
                tasks = [asyncio.create_task(b.listen(listener, server_tls)),
                         asyncio.create_task(a.dial(a.admitted[server], client_tls))]
                try:
                    result = await self.planner.preview(self.request, self.f.login())
                    self.assertTrue(result['passed'], result)
                    self.assertEqual(result['rehearsal']['scheduled'], 2)
                    self.assertEqual(a.neighbors[server].generation, b.neighbors[client].generation)
                    for link in (a.neighbors[server], b.neighbors[client]):
                        self.assertTrue(link.session.heartbeat_current())
                        self.assertEqual(await link.session.call('peer.ping', {}), {'status': 'ok'})
                    a.neighbors[server].session.last_pong -= 12
                    self.assertFalse(a.neighbors[server].session.heartbeat_current())
                finally:
                    await a.stop_tasks(tasks)
        asyncio.run(run())

    def test_no_side_effects_without_admin_and_invalid_requests_are_rejected(self):
        result = asyncio.run(self.planner.preview(self.request))
        self.assertFalse(result['passed'])
        self.assertFalse(self.manager(self.ids[0]).scheduler.split_peers)
        service = self.f.service()
        catalog = governance.inventory(service.state)
        params = dict(action=rehearsal.ACTION, configuration=catalog['configuration'],
                      checkpoint=catalog['checkpoint'], moving=sorted(self.moving),
                      identity=self.f.identity, peers=[self.ids[3]], dial=[self.ids[3]])
        for change in [dict(identity={}), dict(peers=[self.ids[1]], dial=[self.ids[1]]),
                       dict(checkpoint='x'), dict(peers=[]), dict(moving=[])]:
            with self.assertRaises(PeerError):
                asyncio.run(service.rpc(self.ids[0], {**params, **change}))
        self.assertFalse(self.manager(self.ids[0]).scheduler.split_peers)

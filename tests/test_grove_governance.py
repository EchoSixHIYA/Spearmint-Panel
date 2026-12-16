import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from spearmint import grove_governance as governance, grove_voters, mesh_enrollment
from spearmint.grove_governance import Preview
from spearmint.peer.protocol import PeerError
from test_grove_voters import VoterFixture


def member(index):
    return 'spm1-' + format(index, '064x')


def scenario(count=8):
    ids = [member(n) for n in range(count)]
    catalog = {'configuration': 'a' * 64, 'roster': ids[:3], 'current': True, 'admins': 1, 'pending': False,
               'groups': [], 'nodes': {node: f'https://n{n}.example' for n, node in enumerate(ids)}}
    reports = {node: {'status': 'ready', 'public': n % 2 == 0, 'relay': True,
                      'direct': [other for other in ids if other != node]} for n, node in enumerate(ids)}
    return ids, catalog, reports


class SplitPlan(unittest.TestCase):
    def test_compact_split_is_explicit_and_has_no_failure_tolerance(self):
        nodes, catalog, reports = scenario(3)
        request = Preview(split=True, moving=nodes[:1])
        self.assertFalse(governance.plan(catalog, reports, request)['passed'])
        request.compact = True
        plan = governance.plan(catalog, reports, request)
        self.assertTrue(plan['passed'])
        self.assertEqual(plan['moving']['required'], 1)
        self.assertEqual(plan['remaining']['required'], 2)
        self.assertEqual(plan['remaining']['critical'], nodes[1:])
        self.assertEqual(plan['moving']['critical'], nodes[:1])
        request.selected = nodes[:1]
        self.assertFalse(governance.plan(catalog, reports, request)['passed'])

    def test_shared_service_groups_and_disjoint_majorities(self):
        nodes, catalog, reports = scenario()
        catalog['groups'] = [('Mixed', {nodes[0], nodes[-1]}), ('Local', set(nodes[:2]))]
        plan = governance.plan(catalog, reports, Preview(split=True, moving=nodes[4:]))
        self.assertTrue(plan['passed'])
        self.assertEqual(plan['groups'], ['Mixed'])
        self.assertEqual(plan['remaining']['voters'], nodes[:3])
        self.assertEqual(plan['moving']['voters'], [nodes[i] for i in (4, 5, 6)])
        self.assertEqual(plan['moving']['required'], 2)
        self.assertEqual(plan['moving']['critical'], [])
        self.assertEqual(catalog['roster'], nodes[:3])

    def test_explicit_voters_and_even_roster(self):
        nodes, catalog, reports = scenario()
        request = Preview(split=True, moving=nodes[4:], selected=nodes)
        plan = governance.plan(catalog, reports, request)
        self.assertTrue(plan['passed'])
        self.assertEqual(plan['remaining']['required'], 3)
        request.selected = nodes[:6]
        plan = governance.plan(catalog, reports, request)
        self.assertIn('size', plan['moving']['issues'])
        self.assertFalse(plan['passed'])
        request.selected = []
        self.assertFalse(governance.plan(catalog, reports, request)['passed'])
        request.selected = nodes + [nodes[0]]
        with self.assertRaises(PeerError):
            governance.plan(catalog, reports, request)
        with self.assertRaises(PeerError):
            governance.plan(catalog, reports, Preview(split=True, moving=[member(20)]))

    def test_current_majority_remains_required_after_projecting_two_new_majorities(self):
        nodes, catalog, reports = scenario(10)
        for node in nodes[:2]:
            reports[node] = {'status': 'offline'}
        plan = governance.plan(catalog, reports, Preview(split=True, moving=nodes[6:]))
        self.assertFalse(plan['passed'])
        self.assertEqual(plan['issues'], ['current_quorum'])
        self.assertEqual(plan['remaining']['issues'], [])
        self.assertEqual(plan['moving']['issues'], [])
        self.assertEqual(plan['required'], 2)
        self.assertEqual(plan['ready'], 1)

    def test_one_way_edges_and_external_relays_cannot_prove_independence(self):
        nodes, catalog, reports = scenario()
        for i in range(4, 8):
            reports[nodes[i]]['direct'] = nodes[:i]
        plan = governance.plan(catalog, reports, Preview(split=True, moving=nodes[4:]))
        self.assertIn('quorum', plan['moving']['issues'])
        self.assertEqual(plan['moving']['votes'], 1)
        self.assertFalse(plan['passed'])

    def test_relay_loss_and_relay_disabled(self):
        nodes, catalog, reports = scenario()
        for node in nodes[4:7]:
            reports[node]['direct'] = [nodes[7]]
        request = Preview(split=True, moving=nodes[4:], selected=nodes[:3] + nodes[4:7])
        plan = governance.plan(catalog, reports, request)
        self.assertEqual(plan['moving']['critical'], [nodes[7]])
        reports[nodes[7]]['relay'] = False
        self.assertIn('quorum', governance.plan(catalog, reports, request)['moving']['issues'])

    def test_mixed_versions_missing_admin_and_conflicting_origins(self):
        nodes, catalog, reports = scenario()
        self.assertEqual(governance.checked_report({'bootstrap': {}, 'history': None}, nodes[0], catalog),
                         {'status': 'upgrade'})
        catalog['nodes'][nodes[5]] = catalog['nodes'][nodes[4]]
        catalog['pending'], catalog['admins'] = True, 0
        reports[nodes[7]] = {'status': 'upgrade'}
        plan = governance.plan(catalog, reports, Preview(split=True, moving=nodes[4:], selected=nodes[:3] + nodes[4:7]))
        self.assertIn('duplicate_origin', plan['moving']['issues'])
        self.assertEqual(plan['issues'], ['no_admin', 'pending', 'moving_unready'])
        self.assertFalse(plan['passed'])


def connected_fixture(root):
    fixture = VoterFixture(root, new_count=3)
    for node, service in fixture.services.items():
        service.remote.manager = SimpleNamespace(relay_enabled=True, neighbors={
            other: SimpleNamespace(session=SimpleNamespace(closed=False), pair=SimpleNamespace(enabled=True, legacy=False))
            for other in fixture.services if other != node})
        service.remote.connection_for = lambda target: target if target in fixture.reachable else None
    return fixture


class LiveInventory(unittest.TestCase):
    def test_six_real_directories_and_unmodified_voter_state(self):
        root = Path.cwd() / 'work/tmp/voter-p2'
        root.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=root) as tmp:
            fixture = connected_fixture(Path(tmp))
            svc = fixture.service()
            moving = [s.identity()[0] for s in fixture.all_states[3:]]
            def snapshot():
                result = []
                for state in fixture.all_states:
                    with state.connect(read_only=True) as db:
                        result.append((grove_voters.local_state(db), (state.directory / mesh_enrollment.SIGNING_CA).exists(),
                                       db.execute('SELECT COUNT(*) FROM audit').fetchone()[0]))
                return result
            identity = fixture.identity
            before = snapshot()
            with patch.object(svc.state, 'connect', wraps=svc.state.connect) as connections:
                sample = svc.handle(None, {'action': 'history', 'known': {'survey': governance.SURVEY}})
                self.assertEqual(sample['survey']['status'], 'ready')
                connections.assert_called_once_with(read_only=True)
            plan = asyncio.run(svc.planner.preview(Preview(split=True, moving=moving)))
            self.assertTrue(plan['passed'], plan)
            self.assertEqual(plan['moving']['votes'], 3)
            self.assertEqual(plan['remaining']['votes'], 3)
            self.assertEqual(set(plan['moving']['voters']), set(moving))
            self.assertNotIn('checkpoint', json.dumps(plan))
            self.assertEqual(snapshot(), before)
            # A selection change uses the same observation. A manual refresh
            # must bypass it even if the first poll completed just now.
            with patch.object(svc.planner, 'collect', side_effect=AssertionError('unexpected new survey')):
                cached = asyncio.run(svc.planner.preview(Preview(split=True, moving=moving[:2])))
                self.assertEqual(cached['checked_at'], plan['checked_at'])
                self.assertFalse(cached['passed'])
            fixture.reachable.remove(moving[1])
            result = asyncio.run(svc.planner.preview(Preview(split=True, moving=moving, refresh=True)))
            self.assertFalse(result['passed'])
            self.assertIn('moving_unready', result['issues'])
            self.assertEqual(result['moving']['unready'], [moving[1]])
            fixture.reachable.add(moving[1])
            with self.assertRaises(PeerError):
                svc.enqueue(moving[0], True, identity, expected='b'*64)
            self.assertEqual(snapshot(), before)
            request = svc.enqueue(moving[0], True, identity, expected=plan['configuration'])
            self.assertEqual(svc.enqueue(moving[0], True, identity, request, plan['configuration']), request)
            with self.assertRaises(PeerError):
                svc.enqueue(moving[0], True, identity, request, 'b' * 64)
            self.assertTrue(asyncio.run(svc.change(moving[0], True, identity, plan['configuration'])))
            svc.outcome(request, 'succeeded')
            fixture.renew_all()
            result = asyncio.run(svc.planner.preview(Preview()))
            self.assertEqual(result['ready'], 4)
            self.assertEqual(result['required'], 3)
            self.assertNotEqual(result['configuration'], plan['configuration'])
            with self.assertRaises(PeerError) as caught:
                asyncio.run(svc.change(moving[1], True, identity, plan['configuration']))
            self.assertEqual(caught.exception.code, 'GROVE_VOTER_STALE')
            self.assertNotIn(moving[1], grove_voters.status(svc.state)['voters'])

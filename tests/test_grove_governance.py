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
    def test_offline_member_on_original_side_blocks_cutover_even_with_a_majority(self):
        nodes, catalog, reports = scenario()
        reports[nodes[3]] = {'status': 'offline'}
        plan = governance.plan(catalog, reports, Preview(split=True, moving=nodes[4:]))
        self.assertEqual(plan['remaining']['unready'], [nodes[3]])
        self.assertFalse(plan['passed'])
        self.assertFalse(plan['alternatives'])

    def test_auto_replaces_a_disconnected_first_choice_and_rechecks_the_exact_roster(self):
        ids, catalog, reports = scenario(9)
        # The public candidates 4, 6 and 8 don't form a majority. The two
        # internal nodes can reach every member without forwarding.
        for i in range(4, 9):
            reports[ids[i]]['relay'] = False
            reports[ids[i]]['direct'] = [ids[j] for j in range(4, 9) if i != j and (i % 2 or j % 2)]
        request = Preview(split=True, moving=ids[4:], compact=True)
        plan = governance.plan(catalog, reports, request)
        self.assertTrue(plan['passed'], plan)
        self.assertNotEqual(plan['moving']['voters'], ids[4::2])
        request.selected = plan['moving']['voters'] + plan['remaining']['voters']
        self.assertEqual(governance.plan(catalog, reports, request)['review'], plan['review'])
        request.selected = ids[:3] + ids[4::2]
        self.assertFalse(governance.plan(catalog, reports, request)['passed'])
        self.assertNotEqual(governance.plan(catalog, reports, request)['review'], plan['review'])

    def test_eligibility_is_separate_from_relay_and_old_reports_cannot_supply_votes(self):
        ids, catalog, reports = scenario()
        for node in ids[4:]:
            reports[node]['can_vote'] = False
        request = Preview(split=True, moving=ids[4:], compact=True)
        plan = governance.plan(catalog, reports, request)
        self.assertIn('login', plan['moving']['issues'])
        self.assertFalse(plan['passed'])
        self.assertTrue(plan['alternatives'])
        request.moving.append(plan['alternatives'][0])
        plan = governance.plan(catalog, reports, request)
        self.assertTrue(plan['passed'])
        self.assertEqual(len(plan['moving']['voters']), 1)
        reports[ids[5]]['can_vote'] = None
        self.assertFalse(governance.plan(catalog, reports, request)['passed'])

    def test_largest_supported_directory_produces_stable_recommendations(self):
        ids, catalog, reports = scenario(64)
        request = Preview(split=True, moving=ids[3:])
        plan = governance.plan(catalog, reports, request)
        self.assertTrue(plan['passed'])
        request.moving.reverse()
        self.assertEqual(governance.plan(catalog, reports, request), plan)

    def test_auto_prefers_a_resilient_roster_over_existing_voters(self):
        ids, catalog, reports = scenario(9)
        catalog['roster'] = ids[:3] + ids[4:7]
        # Hub 7 links three leaves, and has an independent link to 8.
        for i in (4, 5, 6):
            reports[ids[i]]['direct'] = [ids[7]]
        reports[ids[8]]['direct'] = [ids[7], ids[5]]
        reports[ids[5]]['direct'].append(ids[8])
        request = Preview(split=True, moving=ids[4:])
        plan = governance.plan(catalog, reports, request)
        self.assertTrue(plan['passed'])
        self.assertFalse(plan['moving']['critical'])
        self.assertTrue({ids[5], ids[8]} <= set(plan['moving']['voters']))
        request.selected = catalog['roster']
        self.assertEqual(governance.plan(catalog, reports, request)['moving']['critical'], [ids[7]])

    def test_suggestions_move_only_a_verified_bridge_and_keep_the_original_partition(self):
        ids, catalog, reports = scenario()
        for node in ids[4:]:
            reports[node]['direct'] = [ids[3]]
        request = Preview(split=True, moving=ids[4:], compact=True)
        plan = governance.plan(catalog, reports, request)
        self.assertFalse(plan['passed'])
        self.assertEqual(plan['moving']['disconnected'], ids[4:])
        self.assertEqual(plan['alternatives'], [ids[3]])
        self.assertEqual(request.moving, ids[4:])
        request.moving.append(ids[3])
        self.assertTrue(governance.plan(catalog, reports, request)['passed'])

    def test_automatic_small_sides_and_duplicate_origins(self):
        ids, catalog, reports = scenario()
        for size in (1, 2):
            plan = governance.plan(catalog, reports, Preview(split=True, moving=ids[:size], compact=True))
            self.assertTrue(plan['passed'])
            self.assertEqual(plan['moving']['voters'], ids[:size])
            self.assertEqual(plan['moving']['required'], size)
        for node in ids[4:]:
            catalog['nodes'][node] = 'https://duplicate.example'
        plan = governance.plan(catalog, reports, Preview(split=True, moving=ids[4:], compact=True))
        self.assertFalse(plan['passed'])
        self.assertIn('size', plan['moving']['issues'])
        self.assertEqual(plan['moving']['minimum'], 3)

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


def connected_fixture(root, *, literal_origins=False):
    fixture = VoterFixture(root, new_count=3, literal_origins=literal_origins)
    for node, service in fixture.services.items():
        service.remote.manager = SimpleNamespace(relay_enabled=True, neighbors={
            other: SimpleNamespace(session=SimpleNamespace(closed=False, heartbeat_current=lambda: True),
                                   pair=SimpleNamespace(enabled=True, legacy=False))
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
            # The six directories agree, but the original owner is still
            # enrolled and offline. It cannot acknowledge a cutover.
            self.assertEqual(plan['remaining']['unready'], [fixture.owner.identity()[0]])
            self.assertFalse(plan['passed'])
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
            clock = SimpleNamespace(monotonic=lambda: svc.planner.cached[1], time=governance.time.time)
            with patch.object(governance, 'time', clock):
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

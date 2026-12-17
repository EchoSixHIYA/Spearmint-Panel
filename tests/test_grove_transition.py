import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from types import SimpleNamespace
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pyotp import TOTP

from test_grove_governance import connected_fixture
from spearmint import grove_merge, grove_authorization
from spearmint.peer.grove_service_admin import admin_revision
from spearmint.peer.protocol import wire_b64
from spearmint import (grove_continuity, grove_governance, grove_login, grove_transition as transition,
                       mesh_enrollment)
from spearmint.peer.protocol import PeerError


def split_fixture(root):
    fixture = connected_fixture(root)
    for state in fixture.all_states:
        with state.connect(write=True) as db:
            db.execute('INSERT INTO grove_member_departure VALUES (?,?)', (fixture.owner.identity()[0], '{}'))
            db.execute('UPDATE grove_member SET enabled=0 WHERE node_id=?', (fixture.owner.identity()[0],))
    return fixture


class TransitionTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.f = f = split_fixture(Path(self.temp.name))
        self.request = transition.Split(configuration=grove_governance.inventory(f.states[0])['configuration'],
            name='Orchard', moving=[f.states[0].identity()[0]], selected=f.voters, compact=True, confirm=True)

    def test_cutover_after_all_members_rehearse(self):
        f = self.f
        result = asyncio.run(transition.coordinate(f.service(), self.request, f.identity))
        self.assertFalse(result['waiting'])
        for state in f.all_states:
            self.assertEqual(transition.status(state)['phase'], 'committing')
            self.assertEqual(grove_governance.inventory(state)['roster'], f.voters)
        for state in f.all_states:
            transition.tick(state, now=result['at'] + 1)
            self.assertEqual(transition.status(state)['phase'], 'done')
        for state in f.all_states:
            moving = state == f.states[0]
            with state.connect(read_only=True) as db:
                envelope, anchor = grove_continuity.read_anchor(db)
                self.assertEqual(len(anchor['voters']), 1 if moving else 2)
                self.assertEqual(anchor['realm_id'] != f.realm['id'], moving)
                self.assertEqual(len(anchor['founders']), 1 if moving else 5)
                self.assertEqual(db.execute('SELECT count(*) FROM peer').fetchone()[0], 0 if moving else 4)
                self.assertEqual(len(mesh_enrollment.load_policy(state, db=db).voters), len(anchor['voters']))
            if moving:
                self.assertTrue(grove_continuity.renew(state, envelope, 'nonce', {}))
            if state in f.states:
                self.assertTrue(grove_login.login(state, 'admin', f.password, TOTP(f.secret).now(), '127.0.0.1'))
            else:
                policy = mesh_enrollment.load_policy(state)
                with patch.object(mesh_enrollment, 'listener_address', return_value='192.168.1.83'):
                    mesh_enrollment.refresh_binding(state, policy, state.identity()[0])
                with state.connect(read_only=True) as db:
                    self.assertEqual(db.execute('SELECT bind_ip FROM mesh_profile').fetchone()[0], '192.168.1.83')

    def test_auto_plan_rechecks_what_was_reviewed_before_cutover(self):
        service = self.f.service()
        preview = grove_governance.Preview(split=True, moving=self.request.moving, compact=True)
        plan = asyncio.run(service.planner.preview(preview, self.f.login()))
        self.assertTrue(plan['passed'])
        self.assertEqual(len(plan['remaining']['unavailable']), 3)
        self.assertEqual(len(plan['remaining']['voters']), 2)
        self.request.selected = plan['moving']['voters'] + plan['remaining']['voters']
        self.request.review = '0' * 64
        with self.assertRaises(PeerError):
            asyncio.run(transition.coordinate(service, self.request, self.f.identity))
        self.assertTrue(all(transition.status(s)['phase'] == 'idle' for s in self.f.all_states))
        self.request.review = plan['review']
        receipt = asyncio.run(transition.coordinate(service, self.request, self.f.identity))
        self.assertFalse(receipt['waiting'])
        for state in self.f.all_states:
            transition.tick(state, now=receipt['at'] + 1)
            side = 'moving' if state.identity()[0] in self.request.moving else 'remaining'
            self.assertEqual(grove_governance.inventory(state)['roster'], plan[side]['voters'])

    def test_stale_request_and_missing_receipt_do_not_change_members(self):
        f = self.f
        with self.assertRaises(PeerError):
            asyncio.run(transition.coordinate(f.service(), self.request.model_copy(update={'configuration':'0'*64}), f.identity))
        service = f.service(2)
        original = service.handle
        def lost(pair, params):
            if params.get('phase') == 'stage':
                raise PeerError('OFFLINE', 'Not connected')
            return original(pair, params)
        service.handle = lost
        with self.assertRaises(PeerError):
            asyncio.run(transition.coordinate(f.service(), self.request, f.identity))
        for state in f.all_states:
            self.assertEqual(transition.status(state)['phase'], 'idle')
            self.assertEqual(grove_governance.inventory(state)['roster'], f.voters)

    def test_lost_commit_recovers_only_with_same_signed_decision(self):
        f = self.f
        service = f.service(4)
        original = service.handle
        def lose_commit(pair, params):
            if params.get('phase') == 'commit':
                raise PeerError('OFFLINE', 'Interrupted')
            return original(pair, params)
        service.handle = lose_commit
        result = asyncio.run(transition.coordinate(f.service(), self.request, f.identity))
        self.assertEqual(result['waiting'], [service.remote.local_id])
        transition.tick(f.states[0], now=result['at'] + 1)
        proof = transition.recovery(f.states[0])['proof']
        with self.assertRaises(PeerError):
            transition.recovery(service.state, proof[:10])
        self.assertEqual(transition.status(service.state)['phase'], 'preparing')
        transition.recovery(service.state, proof)
        transition.tick(service.state, now=result['at'] + 1)
        self.assertEqual(transition.status(service.state)['phase'], 'done')

    def grant(self, service):
        state = service.state
        key = Ed25519PrivateKey.generate()
        public = wire_b64(key.public_key().public_bytes_raw())
        with state.connect(read_only=True) as db:
            _, anchor = grove_authorization.context(db)
            revision = admin_revision(db, anchor['realm_id'], self.f.users[0]['id'])
            challenge = grove_authorization.challenge(db, SimpleNamespace(token_hash=b'fixture'),
                                                        state.identity()[0], revision, ['voters'])
        votes = [grove_authorization.key_vote(self.f.services[n].state, 'admin', public) for n in anchor['voters']]
        return grove_authorization.issue(key, challenge, votes)

    def test_split_then_joint_merge(self):
        f = self.f
        from spearmint.grove_service_groups import Definitions
        group = {'name': 'API', 'members': [
            {'node_id': s.identity()[0], 'service_id': str(index) * 32, 'name': 'service', 'status_only': index == 1}
            for index, s in enumerate(f.states[:2])]}
        for state in f.all_states:
            defs = Definitions(state, state.identity()[0])
            with state.connect(write=True) as db:
                defs.store(db, f.realm['id'], defs.signed(f.realm['id'], '0' * 32, 1, group))
        result = asyncio.run(transition.coordinate(f.service(), self.request, f.identity))
        for state in f.all_states:
            transition.tick(state, now=result['at'] + 1)
        first, second = f.service(1), f.service(0)
        split_groups = set()
        for index, state in enumerate(f.states[:2]):
            with state.connect(read_only=True) as db:
                row = db.execute('SELECT id, definition FROM grove_service_group').fetchone()
                split_groups.add(row[0])
                self.assertEqual(json.loads(row[1])['members'], [group['members'][index]])
        self.assertEqual(len(split_groups), 2)
        a, b = self.grant(first), self.grant(second)
        left = asyncio.run(grove_merge.describe(first, a, second.remote.local_id))
        right = asyncio.run(grove_merge.describe(second, b, first.remote.local_id))
        with self.assertRaises(PeerError):
            grove_merge.build([left, left])
        plan = grove_merge.build([left, right])
        self.assertEqual(grove_merge.review(first, plan, a, second.remote.local_id)['members'], 6)
        from spearmint import grove_voters
        initial = asyncio.run(grove_merge.prepare(first, plan, a, False, None))
        self.assertEqual(transition.status(first.state)['phase'], 'preparing')
        self.assertEqual(transition.status(second.state)['phase'], 'done')
        with self.assertRaises(PeerError):
            asyncio.run(grove_merge.prepare(second, plan, b, True, {}))
        decision = asyncio.run(grove_merge.prepare(second, plan, b, True, grove_voters.unpack(initial['ballots'])))
        asyncio.run(grove_merge.finish(first, grove_voters.unpack(decision['proof'])))
        for state in f.all_states:
            transition.tick(state, now=plan['expires'])
            self.assertEqual(grove_governance.inventory(state)['roster'], sorted(f.voters))
            self.assertEqual(len(grove_governance.inventory(state)['nodes']), 6)
            self.assertEqual(mesh_enrollment.load_policy(state).realm, f.realm['id'])

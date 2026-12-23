"""Isolated signed Mesh peers. No live membership or credentials are used."""
import asyncio
import copy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pyotp import TOTP

from spearmint import grove_continuity, grove_identity_pool as pool, grove_login
from spearmint import grove_replica_rotation as rotation, grove_voters
from spearmint.peer.protocol import PeerError
from test_grove_voters import VoterFixture


class ReplicaTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.f = VoterFixture(Path(temp.name))
        self.uid = self.f.users[0]['id']
        self.spare = self.f.service(3)
        self.local = self.spare.remote.local_id
        for state in self.f.all_states:
            with state.connect(write=True) as db:
                owner = self.f.owner.identity()[0]
                db.execute('INSERT INTO grove_member_departure VALUES (?,?)', (owner, '{}'))
                db.execute('UPDATE grove_member SET enabled=0 WHERE node_id=?', (owner,))

    def sample(self, down):
        for n, service in self.f.services.items():
            peers = self.f.services.keys() - down
            rotation.observe(service, set(self.f.services), {p: True for p in peers})
            for node in down - {n}:
                service.missing_since[node] -= rotation.DELAY + 1

    def roster(self, state):
        with state.connect(read_only=True) as db:
            anchor = grove_continuity.read_anchor(db)[1]
            return pool.for_account(db, anchor, self.uid)['_identity_nodes']

    def test_replace_after_sustained_loss_and_discard_obsolete_material_on_return(self):
        outgoing = self.f.states[2]
        down = outgoing.identity()[0]
        self.f.reachable.remove(down)
        rotation.observe(self.spare, set(self.f.services), {p: True for p in self.f.reachable})
        self.assertIsNone(rotation.candidate(self.spare))
        self.sample({down})
        for _ in self.f.users:
            asyncio.run(rotation.maintain(self.spare))
        with self.f.new.connect(read_only=True) as db:
            log = rotation.history(db)
            self.assertNotIn(self.f.secret, json.dumps(log))
            self.assertNotIn(self.f.password_hash, json.dumps(log))
        self.assertIn(self.local, self.roster(self.f.new))
        self.assertNotIn(down, self.roster(self.f.new))
        bad = copy.deepcopy(log)
        bad[self.uid][0]['change']['nodes'][0] = down
        with self.assertRaises(PeerError):
            rotation.synchronize(self.f.service(), grove_voters.pack(bad))
        self.assertEqual(self.roster(self.f.states[0]), self.f.voters)
        self.f.reachable.add(down)
        for state in self.f.states:
            asyncio.run(self.f.services[state.identity()[0]].synchronize())
            self.assertEqual(self.roster(state), self.roster(self.f.new))
        with outgoing.connect(read_only=True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM grove_login_verifier').fetchone()[0], 0)
        self.assertTrue(grove_login.login(self.f.new, 'admin', self.f.password,
                                          TOTP(self.f.secret).now(), 'local'))

    def test_no_downgrade_with_two_unavailable_or_only_one_observer(self):
        down = set(self.f.voters[:2])
        self.sample(down)
        self.assertIsNone(rotation.candidate(self.spare))
        self.sample({self.f.voters[0]})
        self.f.services[self.f.voters[1]].missing_since.clear()
        with self.assertRaises(PeerError):
            asyncio.run(rotation.maintain(self.spare))
        self.assertEqual(self.roster(self.f.new), self.f.voters)

    def test_missing_record_repaired_by_two_distinct_holders_only(self):
        service = self.f.service()
        with service.state.connect(write=True) as db:
            db.execute('DELETE FROM grove_login_verifier WHERE user_id=?', (self.uid,))
        self.assertIsNone(pool.pending(self.spare))
        first = self.f.states[1].identity()[0]
        self.f.reachable.remove(first)
        with self.assertRaises(PeerError):
            asyncio.run(pool.repair(service))
        self.f.reachable.add(first)
        nodes, key = pool.pending(service)
        params = {'action': 'replicas', 'operation': 'repair', 'phase': 'seal',
                  'keys': {service.remote.local_id: key}}
        with self.assertRaises(PeerError):
            asyncio.run(self.spare.rpc(first, params))
        replies = asyncio.run(service.gather(nodes, params))
        self.assertNotIn(self.f.secret, json.dumps(replies))
        packets = {n: p[service.remote.local_id] for n, p in replies.items()}
        bad = copy.deepcopy(packets)
        bad[first][0] = bad[first][0][::-1]
        with self.assertRaises(PeerError):
            pool.receive_repair(service, {'key': key, 'packets': bad})
        with self.assertRaises(PeerError):
            pool.receive_repair(service, {'key': key, 'packets': packets})
        asyncio.run(pool.repair(service))
        self.assertIsNone(pool.pending(service))
        self.assertTrue(grove_login.login(service.state, 'admin', self.f.password, TOTP(self.f.secret).now(), 'local'))

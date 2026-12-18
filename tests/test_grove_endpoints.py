from types import SimpleNamespace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from spearmint.peer.grove_endpoints import GroveEndpoints, GroveMembers
from spearmint.peer.signed import SignedRecord


class GroveEndpointsTest(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.local = 'spm1-' + '1' * 64
        self.remote = 'spm1-' + '2' * 64
        self.endpoints = GroveEndpoints(self.local, self.key)
        self.pair = SimpleNamespace(node_id=self.remote, mesh_id='owned-mesh', enabled=True, legacy=False,
            host='node.mesh.invalid', port=None, bind_ip='172.16.1.2', listen_port=8766, local_pem=b'owned')

    def test_public_member_bootstraps_without_waiting_for_an_endpoint_gossip_round(self):
        trust = GroveMembers('owned', {self.local: 'https://localhost:18443', self.remote: 'https://59.110.115.144:8765'})
        result = self.endpoints.update(trust, {self.remote: self.pair})
        self.assertEqual(result[self.remote], (('59.110.115.144', 18766), ('59.110.115.144', 8766)))

    def test_explicit_old_or_custom_ports_take_precedence_over_defaults(self):
        trust = GroveMembers('owned', {self.remote: 'https://59.110.115.144:443'})
        for port in (8766, 27777):
            self.pair.port = port
            self.assertEqual(self.endpoints.update(trust, {self.remote: self.pair})[self.remote],
                             (('59.110.115.144', port),))

    def test_loopback_member_has_no_fabricated_lan_destination(self):
        trust = GroveMembers('owned', {self.local: 'https://localhost:18443', self.remote: 'https://localhost:18778'})
        self.assertEqual(self.endpoints.update(trust, {self.remote: self.pair}), {})

    def test_public_member_advertises_its_registered_address_behind_nat(self):
        self.endpoints.update(GroveMembers('owned', {self.local: 'https://59.110.115.144:8765'}), {})
        with patch('spearmint.peer.grove_endpoints.certificate', return_value=SimpleNamespace()), patch('spearmint.peer.grove_endpoints.fingerprint', return_value='a' * 64):
            reply = self.endpoints.page(self.pair, True)
        data = SignedRecord.parse(reply['records'][0], limit=1024).payload()
        self.assertEqual((data['ip'], data['port']), ('59.110.115.144', 8766))

    def test_private_member_advertises_new_address_as_soon_as_listener_moves(self):
        self.endpoints.update(GroveMembers('owned', {self.local: 'https://127.0.0.1:18443'}), {})
        with (patch('spearmint.peer.grove_endpoints.certificate', return_value=SimpleNamespace()),
              patch('spearmint.peer.grove_endpoints.fingerprint', return_value='a' * 64)):
            before = self.endpoints.page(self.pair, True)
            self.pair.bind_ip = '172.16.1.3'
            after = self.endpoints.page(self.pair, True)
        previous = SignedRecord.parse(before['records'][0], limit=1024).payload()
        current = SignedRecord.parse(after['records'][0], limit=1024).payload()
        self.assertEqual((previous['ip'], current['ip']), ('172.16.1.2', '172.16.1.3'))
        self.assertEqual(current['fingerprint'], previous['fingerprint'])

    def test_enrolled_private_origin_follows_signed_dhcp_move_only_on_the_new_lan(self):
        origin = 'https://192.168.1.47:8765'
        members = GroveMembers('owned', {self.local: 'https://localhost:18443', self.remote: origin})
        remote_key = Ed25519PrivateKey.generate()
        publisher = GroveEndpoints(self.remote, remote_key)
        publisher.update(members, {})
        self.pair.bind_ip = '192.168.1.4'
        self.pair.remote_pem = b'remote'
        self.pair.fingerprint = 'a' * 64
        pairs = {self.remote: self.pair}
        self.assertEqual(self.endpoints.update(members, pairs)[self.remote], (('192.168.1.47', 18766), ('192.168.1.47', 8766)))
        moved = SimpleNamespace(**(vars(self.pair) | {'bind_ip': '192.168.1.83', 'listen_port': 18766}))
        leaf = SimpleNamespace(public_key=remote_key.public_key)
        prefix = 'spearmint.peer.grove_endpoints.'
        with (patch(prefix+'certificate', return_value=leaf), patch(prefix+'is_current', return_value=True),
              patch(prefix+'fingerprint', return_value=self.pair.fingerprint)):
            reply = publisher.page(moved, True)
            self.endpoints.accept(reply, pairs)
        with patch(prefix+'on_same_lan', return_value=True):
            self.assertEqual(self.endpoints.update(members, pairs)[self.remote], (('192.168.1.83', 18766),))
            self.assertEqual(self.endpoints.connection_address(origin, self.pair), ('192.168.1.83', True))
        with patch(prefix+'on_same_lan', return_value=False):
            self.assertNotIn(self.remote, self.endpoints.update(members, pairs))
        self.assertEqual(members.origins[self.remote], origin)
        public = GroveMembers('owned', {self.remote: 'https://59.110.115.144:8765'})
        self.assertEqual(self.endpoints.update(public, pairs)[self.remote], (('59.110.115.144', 18766), ('59.110.115.144', 8766)))

    def test_explicit_advertisement_takes_priority_over_interface(self):
        publisher = GroveEndpoints(self.local, self.key, advertise_ip='10.2.3.4', advertise_port=28766)
        publisher.update(GroveMembers('owned', {self.local: 'https://192.168.1.47:8765'}), {})
        with (patch('spearmint.peer.grove_endpoints.certificate'),
              patch('spearmint.peer.grove_endpoints.fingerprint', return_value='a'*64)):
            record = SignedRecord.parse(publisher.page(self.pair, True)['records'][0]).payload()
        self.assertEqual((record['ip'], record['port']), ('10.2.3.4', 28766))


if __name__ == '__main__':
    unittest.main()

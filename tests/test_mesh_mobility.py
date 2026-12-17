"""Regression tests for DHCP and NAT changes in a handed-off Grove."""
import asyncio
from dataclasses import replace
from ipaddress import ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import test_grove_ingress
from test_grove_accounts import AccountLink
from test_grove_voters import VoterFixture
from spearmint import grove_availability, grove_login, mesh_binding, mesh_enrollment
from spearmint.peer import pairing
from spearmint.peer.grove_endpoints import GroveEndpoints, trusted_members
from spearmint.peer.manager import GroveIngress, PeerManager


def transport(state):
    local = state.identity()[0]
    manager = PeerManager(state, local, dial_enabled=False)
    manager.grove_endpoints = GroveEndpoints(local, state.signing_key())
    (manager.pairs, manager.discovery_enabled, manager.networks, manager.endpoints, manager.forwarding_enabled,
     trust, manager.automatic_members, manager.quarantines) = manager.read_members()
    manager.endpoints.update(manager.grove_endpoints.update(trust, manager.pairs))
    manager.admitted = manager.admit(manager.pairs, {})
    return manager


class MeshMobilityTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.grove = VoterFixture(Path(directory.name))
        self.server = self.grove.states[0]
        self.client = self.grove.new
        self.member = self.client.identity()[0]
        pairing.set_neighbor(self.server, self.member, '221.225.239.142', allow_public=True)

    def test_fixed_neighbor_can_reconnect_from_changed_nat_with_its_pinned_certificate(self):
        manager = transport(self.server)
        pair = manager.admitted[self.member]
        self.assertEqual(pair.fixed_source_ip, '221.225.239.142')
        self.assertIn(self.member, manager.automatic_members)
        address = '221.225.35.240'
        self.assertTrue(manager.address_allowed(pair, address))
        ingress = manager.grove_address(pair, inbound=True)
        self.assertIsInstance(ingress, GroveIngress)
        self.assertEqual(manager.read_neighbor(self.member, address, ingress), pair)
        self.assertIsNone(manager.read_neighbor(self.member, address, None))
        self.assertIsNone(manager.read_neighbor(self.member, address, replace(ingress, realm_id='other')))
        # The old address remains a dial candidate. A new inbound source is
        # never promoted to an arbitrary outbound destination.
        fixed = (pair.fixed_source_ip, pair.port)
        self.assertTrue(manager.automatic_address_allowed(pair, fixed[0], fixed, None))
        self.assertFalse(manager.automatic_address_allowed(pair, address, (address, pair.port), None))
        server_tls, _ = manager.contexts(pair)
        other = transport(self.client)
        _, client_tls = other.contexts(other.admitted[manager.local_id])
        asyncio.run(test_grove_ingress.GroveIngressTest().exchange(
            manager, self.member, pair.mesh_id, server_tls, client_tls, mesh_enrollment.subject_name(manager.local_id)))

    def test_expired_login_retains_transport_only_until_quorum_confirms(self):
        with self.client.connect(write=True) as db:
            db.execute('UPDATE grove_login_continuity SET lease_until=?', (int(time.time()) - 13 * 3600,))
            db.execute('DELETE FROM peer_neighbor')
        manager = transport(self.client)
        voters = self.grove.states
        for voter in voters:
            self.assertIn(voter.identity()[0], manager.admitted)
        network = {}
        client = AccountLink(self.client, network)
        network[voters[0].identity()[0]] = AccountLink(voters[0], network)
        self.assertFalse(asyncio.run(client.sync()))
        with self.client.connect(read_only=True) as db:
            self.assertEqual(grove_availability.status(db)['mode'], 'unavailable')
            self.assertIsNone(grove_login.usable_replica(db, int(time.time()), operational=True))
            self.assertIsNone(trusted_members(db, self.member, operational=True, transport=True))
        network[voters[1].identity()[0]] = AccountLink(voters[1], network)
        self.assertTrue(asyncio.run(client.sync()))
        with self.client.connect(read_only=True) as db:
            self.assertEqual(grove_availability.status(db)['mode'], 'online')
            self.assertIsNotNone(grove_login.usable_replica(db, int(time.time()), operational=True))
            self.assertIsNotNone(trusted_members(db, self.member, operational=True))

    def test_explicit_network_and_membership_changes_still_restrict_inbound(self):
        manager = transport(self.server)
        ingress = manager.grove_address(manager.admitted[self.member], inbound=True)
        address = '221.225.35.240'
        with self.server.connect(write=True) as db:
            db.execute("INSERT INTO peer_network VALUES (?, '192.168.56.0/24', 8766)", (self.member,))
        self.assertNotIn(self.member, manager.read_members()[-2])
        self.assertIsNone(manager.read_neighbor(self.member, address, ingress))
        with self.server.connect(write=True) as db:
            db.execute('DELETE FROM peer_network')
            db.execute('UPDATE grove_member SET enabled=0 WHERE node_id=?', (self.member,))
        self.assertNotIn(self.member, manager.read_members()[-2])
        self.assertIsNone(manager.read_neighbor(self.member, address, ingress))
        self.assertIsNone(manager.read_neighbor(self.member, '221.225.239.142', None))
        with self.server.connect(write=True) as db:
            db.execute('UPDATE grove_member SET enabled=1 WHERE node_id=?', (self.member,))
            db.execute("UPDATE grove_login_continuity SET anchor='{}'")
        self.assertNotIn(self.member, manager.read_members()[-2])
        self.assertIsNone(manager.read_neighbor(self.member, address, ingress))

    def test_unavailable_address_does_not_override_a_working_listener_or_pick_an_unrouted_adapter(self):
        addresses = {'192.168.101.227': ip_network('192.168.101.0/24'),
                     '192.168.101.152': ip_network('192.168.101.0/24'),
                     '172.16.1.3': ip_network('172.16.1.0/24')}
        with patch.object(mesh_binding, 'active_addresses', side_effect=lambda: dict(addresses)):
            self.assertEqual(mesh_binding.listener_address([], '192.168.101.227'), '192.168.101.227')
            self.assertEqual(mesh_binding.listener_address([], '192.168.101.227', unavailable='192.168.101.227'),
                             '192.168.101.152')
            self.assertIsNone(mesh_binding.listener_address([], '10.0.0.2', unavailable='10.0.0.2'))

    def test_pre_enrollment_profiles_follow_dhcp_without_changing_identity(self):
        old, new = '192.168.101.227', '192.168.101.152'
        for state, policy in ((self.server, mesh_enrollment.load_policy(self.server)),
                              (self.client, replace(mesh_enrollment.load_policy(self.client), bind_ip=None)),
                              (self.client, None)):
            local = state.identity()[0]
            with state.connect(write=True) as db:
                db.execute('DELETE FROM mesh_enrollment_local')
                db.execute('UPDATE mesh_profile SET bind_ip=?,address_issued_at=100', (old,))
                db.execute('UPDATE grove_login_continuity SET lease_until=1')
                before = tuple(db.execute('SELECT mesh_id,listen_port,local_pem FROM mesh_profile').fetchone())
            addresses = {ip: ip_network('192.168.101.0/24') for ip in (old, new)}
            with patch.object(mesh_binding, 'active_addresses', return_value=addresses):
                mesh_enrollment.refresh_binding(state, policy, local, unavailable=old)
            with state.connect(read_only=True) as db:
                self.assertEqual(tuple(db.execute('SELECT mesh_id,listen_port,local_pem FROM mesh_profile').fetchone()), before)
                self.assertEqual(tuple(db.execute('SELECT bind_ip,address_issued_at FROM mesh_profile').fetchone()), (new, 0))
            self.assertEqual(state.verify(), local)

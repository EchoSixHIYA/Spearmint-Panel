"""LAN endpoint, routing and Wake-on-LAN regressions. No live Grove or UDP needed."""
import asyncio
from dataclasses import replace
from ipaddress import ip_network
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace as Obj
import unittest
from unittest.mock import AsyncMock, Mock, patch

from spearmint import mesh_binding
from spearmint.peer import lan, pairing, wake
from spearmint.peer.manager import GroveLan
from spearmint.peer.path_selection import Candidate, Selector
from spearmint.peer.protocol import PeerError
from spearmint.peer.services import PeerServices
from test_grove_voters import VoterFixture
from test_mesh_mobility import transport


LOCAL = '192.168.44.10'
REMOTE = '192.168.44.13'
NET = ip_network('192.168.44.0/24')
MAC = '021122334455'
LAN2 = '192.168.44.14'
WIFI = '022222222222'
WIRED = '023333333333'
BACKUP = '024444444444'


class Interfaces(unittest.TestCase):
    def test_mesh_wifi_advertises_wired_first_only_on_the_authenticated_lan(self):
        link = Obj(lan=True, local_ip=LOCAL, address=REMOTE)
        other = '10.0.0.5'
        interfaces = {LOCAL: NET, LAN2: NET, other: ip_network('10.0.0.0/24')}
        def nic(ip, mac):
            return [Obj(family=socket.AF_INET, address=ip), Obj(family=wake.psutil.AF_LINK, address=mac)]
        snapshot = {'wireless': nic(LOCAL, WIFI), 'ethernet': nic(LAN2, WIRED), 'other': nic(other, MAC)}
        with (patch.object(wake, 'active_addresses', return_value=interfaces),
              patch.object(wake.psutil, 'net_if_addrs', return_value=snapshot),
              patch.object(wake, 'priority', side_effect=lambda name: (name == 'ethernet', True))):
            self.assertEqual(wake.profile(link), {'macs': [WIRED, WIFI]})
            link.address = '10.0.0.12'
            with self.assertRaises(ValueError):
                wake.profile(link)
            link.address, link.lan = REMOTE, False
            with self.assertRaises(ValueError):
                wake.profile(link)

    def test_same_subnet_uses_system_route_and_keeps_other_subnets(self):
        observer = lan.LanDiscovery()
        addresses = {LOCAL: NET, '192.168.44.14': NET, '10.0.0.2': ip_network('10.0.0.0/24')}
        with patch.object(lan.socket, 'socket') as factory:
            sock = factory.return_value.__enter__.return_value
            sock.getsockname.return_value = ('192.168.44.14', 6001)
            observer.configure(addresses, 1, lan.preferred_sources(addresses))
            self.assertEqual(observer.sources(LOCAL), ('192.168.44.14', '10.0.0.2'))
            sock.sendto.assert_not_called()
            sock.getsockname.return_value = ('198.18.0.1', 6002)
            observer.configure(addresses, 5, lan.preferred_sources(addresses))
            self.assertEqual(observer.sources(LOCAL), (LOCAL, '10.0.0.2'))
            sock.connect.side_effect = OSError('route unavailable')
            self.assertEqual(lan.preferred_sources(addresses), {})

    def test_slow_lan_cannot_reclaim_an_established_relay_on_one_good_pong(self):
        direct = Candidate(('a', 'b'), 'local', verified=True, lan=True)
        relay = Candidate(('a', 'r', 'b'), 'relay', verified=True)
        selector = Selector()
        relay.latency.add(50, 0)
        selector.select([relay], 0)
        for t, rtt in enumerate([1100, 900, 1800, 5, 700, 5], 1):
            direct.latency.add(rtt, t)
            relay.latency.add(50, t)
            self.assertEqual(selector.select([relay, direct], t).candidate, relay)
        direct.latency.add(6, 7)
        self.assertEqual(selector.select([relay, direct], 7).reason, 'lan_preferred')

    def test_virtual_listener_replaced_and_manual_override_respected(self):
        entry = lambda ip: Obj(address=ip, family=socket.AF_INET, netmask='255.255.255.0')
        old = '172.22.80.1'
        addr = {'vEthernet (WSL)': [entry(old)], 'Ethernet': [entry(LOCAL)], 'wifi': [entry('10.0.0.1')]}
        stats = {name: Obj(isup=name != 'wifi') for name in addr}
        with (patch.object(mesh_binding.psutil, 'net_if_addrs', return_value=addr),
              patch.object(mesh_binding.psutil, 'net_if_stats', return_value=stats)):
            self.assertEqual(mesh_binding.listener_address([], old), LOCAL)
            self.assertEqual(mesh_binding.listener_address([], old, pinned=True), old)
            stats['Ethernet'].isup = False
            self.assertEqual(mesh_binding.listener_address([], old), old)

    def test_any_live_subnet_but_never_local_address_or_broadcast(self):
        addresses = {LOCAL: NET, '10.0.0.2': ip_network('10.0.0.0/24')}
        self.assertTrue(mesh_binding.on_link(REMOTE, addresses))
        self.assertTrue(mesh_binding.on_link('10.0.0.3', addresses))
        self.assertFalse(mesh_binding.on_link('10.0.0.3', addresses, LOCAL))
        for ip in (LOCAL, '192.168.44.255', '192.168.44.0', '192.168.45.5', '8.8.8.8'):
            self.assertFalse(mesh_binding.on_link(ip, addresses))

    def test_network_change_closes_old_socket_and_multicast_failure_is_optional(self):
        observer = lan.LanDiscovery()
        observer.sock = old = Mock()
        observer.configure({LOCAL: NET}, 0)
        old.close.assert_called_once()
        directory = Obj(members=Obj(mobile=True, realm_id='g', origins={'peer': ''}))
        with patch.object(observer, 'open', side_effect=OSError('udp blocked')):
            observer.tick(directory, {'peer': Obj()}, {'peer'}, (), 0)
        self.assertEqual(observer.last_error, 'udp blocked')
        self.assertIsNone(observer.endpoint('peer'))

    def test_announce_uses_exact_source_and_broadcast_even_without_multicast(self):
        with patch.object(lan.socket, 'socket') as factory:
            sender = factory.return_value.__enter__.return_value
            sender.sendto.side_effect = [OSError('multicast filtered'), 5]
            lan.announce(LOCAL, NET, b'owned')
            sender.bind.assert_called_once_with((LOCAL, 0))
            self.assertEqual(sender.sendto.call_args_list[0].args, (b'owned', (lan.GROUP, lan.PORT)))
            self.assertEqual(sender.sendto.call_args_list[1].args, (b'owned', ('192.168.44.255', lan.PORT)))
            sender.reset_mock()
            sender.sendto.side_effect = None
            lan.announce(LOCAL, ip_network('192.168.44.10/31'), b'owned')
            sender.sendto.assert_called_once_with(b'owned', (lan.GROUP, lan.PORT))

    def test_fresh_lan_resists_spikes_and_returns_from_relay(self):
        local = Candidate(('a', 'b'), '1', verified=True, lan=True)
        relay = Candidate(('a', 'r', 'b'), '2', verified=True)
        selector = Selector()
        for t in range(3):
            relay.latency.add(30, t)
        selector.select([relay], 2)
        local.latency.add(4, 3)
        self.assertEqual(selector.select([relay, local], 3).reason, 'lan_preferred')
        for t in range(4, 32):
            relay.latency.add(30, t)
            local.latency.add(1800 if t % 2 else 5, t)
            self.assertEqual(selector.select([relay, local], t).candidate, local)
        for t in range(32, 40):
            relay.latency.add(30, t)
            local.latency.add(600, t)
            choice = selector.select([relay, local], t)
        self.assertEqual(choice.candidate, relay)
        self.assertFalse(local.preferred_lan(60))
        self.assertFalse(replace(relay, lan=True).preferred_lan(39))
        self.assertEqual(selector.select([local], 39).reason, 'failure')

    def test_magic_packet_and_adapter_guard(self):
        record = {'routes': [{'network': str(NET), 'mac': MAC, 'adapter': WIFI, 'seen': 55}]}
        with (patch.object(wake, 'local_mac', return_value=WIFI),
              patch('spearmint.peer.lan_egress._linux_interface'),
              patch.object(wake.socket, 'socket') as factory):
            self.assertFalse(list(wake.destinations(record, {LOCAL: NET}, 56 + wake.RETENTION)))
            wrong = {'routes': [dict(record['routes'][0], adapter=MAC)]}
            self.assertFalse(list(wake.destinations(wrong, {LOCAL: NET}, 56)))
            self.assertFalse(list(wake.destinations(record, {}, 56)))
            wake.send_magic(*next(wake.destinations(record, {LOCAL: NET}, 56)))
            sock = factory.return_value.__enter__.return_value
            sock.bind.assert_called_once_with((LOCAL, 0))
            sock.sendto.assert_called_once_with(b'\xff' * 6 + bytes.fromhex(MAC) * 16, ('192.168.44.255', 9))
        for value in ('000000000000', 'ff1122334455', 'bad', 123):
            with self.assertRaises(ValueError):
                wake.mac_bytes(value)


class LanMember(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        grove = VoterFixture(Path(directory.name))
        self.state = grove.states[0]
        self.key = grove.new.signing_key()
        self.node = grove.new.identity()[0]
        pairing.set_neighbor(self.state, self.node, '221.225.239.142', allow_public=True)
        self.manager = transport(self.state)
        self.pair = self.manager.admitted[self.node]
        self.trust = self.manager.grove_endpoints.members
        self.lan = self.manager.lan
        self.lan.realm = self.trust.realm_id
        self.lan.interfaces = {LOCAL: NET}
        self.peers = {lan.tag(self.trust.realm_id, self.node): self.pair}

    def test_scope_signature_ttl_move_and_connection_admission(self):
        now = int(time.time())
        def packet(ip=REMOTE, key=self.key, issued=now, port=28888, realm=self.trust.realm_id):
            return lan.beacon(realm, self.pair.mesh_id, self.node, (ip, port), key, issued)
        for wrong in (b'bad', b'x' * 1300, packet(port=9), packet(key=self.state.signing_key()),
                      packet(realm='other'), packet(ip=LOCAL), packet(issued=now-21), packet(issued=now+10)):
            self.lan.accept(wrong, REMOTE, self.peers, now)
            self.assertIsNone(self.lan.endpoint(self.node))
        self.lan.accept(packet(), REMOTE, {}, now)
        self.assertIsNone(self.lan.endpoint(self.node))
        self.lan.accept(packet(), REMOTE, self.peers, now)
        endpoint = (REMOTE, 28888)
        self.assertEqual(self.lan.endpoint(self.node), endpoint)
        self.manager.endpoints[self.node] = (endpoint,)
        address = self.manager.grove_address(self.pair, inbound=False, endpoint=endpoint)
        self.assertIsInstance(address, GroveLan)
        self.assertEqual(self.manager.read_neighbor(self.node, REMOTE, address), self.pair)
        self.assertTrue(self.manager.automatic_address_allowed(self.pair, REMOTE, endpoint, address))
        self.assertIsNone(self.manager.read_neighbor(self.node, REMOTE, replace(address, realm_id='other')))
        self.assertEqual(self.manager.dial_targets(self.pair)[0], endpoint)
        self.lan.accept(packet('192.168.44.77', issued=now+1), '192.168.44.77', self.peers, now)
        self.lan.accept(packet(), REMOTE, self.peers, now)
        self.assertEqual(self.lan.endpoint(self.node)[0], '192.168.44.77')
        with patch('time.time', return_value=now+30):
            self.assertIsNone(self.lan.endpoint(self.node))
            self.assertFalse(self.manager.automatic_address_allowed(self.pair, REMOTE, endpoint, address))
            link = Obj(pair=self.pair, address=REMOTE, local_ip=LOCAL, lan=True, grove_address=address)
            self.assertTrue(self.manager.neighbor_address_current(link))
            self.manager.automatic_members.clear()
            self.assertFalse(self.manager.neighbor_address_current(link))

    def test_wake_cache_is_scoped_admin_only_and_survives_restart(self):
        actor = Obj(operation_actor='test', address='local', require=Mock())
        link = Obj(lan=True, pair=self.pair, local_ip=LOCAL, address=REMOTE)
        query = dict(node_id=self.node, send=False)
        with (patch.object(wake, 'active_addresses', return_value={LOCAL: NET}),
              patch.object(wake, 'local_mac', return_value='022222222222'),
              patch.object(wake, 'send_magic') as send):
            wake.remember(self.state, self.trust, link, {'macs': [MAC]})
            manager = transport(self.state)
            self.assertTrue(wake.request(self.state, manager, actor, query)['available'])
            with self.assertRaises(PeerError):
                wake.request(self.state, manager, actor, dict(query, mac=MAC, send=True))
            send.assert_not_called()
            self.assertTrue(wake.request(self.state, manager, actor, dict(query, send=True))['sent'])
            with self.assertRaises(PeerError):
                wake.request(self.state, manager, actor, dict(query, send=True))
            manager.automatic_members.clear()
            self.assertFalse(wake.request(self.state, manager, actor, query)['available'])
            send.assert_called_once()
            actor.require.assert_called()

    def test_wake_multi_exit_dhcp_standby_and_independent_expiry(self):
        actor = Obj(operation_actor='test', address='local', require=Mock())
        link = Obj(lan=True, pair=self.pair, local_ip=LOCAL, address=REMOTE)
        query = dict(node_id=self.node, send=True)
        moved = '192.168.44.88'
        interfaces = {LAN2: NET, LOCAL: NET}
        macs = {LAN2: WIRED, moved: WIRED, LOCAL: WIFI}
        with (patch.object(wake, 'active_addresses', return_value=interfaces),
              patch.object(wake, 'local_mac', side_effect=lambda ip, _: macs[ip]),
              patch.object(wake, 'priority', return_value=(False, True)),
              patch.object(wake, 'send_magic', side_effect=[OSError(), None, None, None]) as send):
            wake.remember(self.state, self.trust, link, {'macs': [MAC, BACKUP, MAC]})
            path = self.state.directory / wake.FILE
            first = wake.read(path)[self.node]
            preferred = first['routes'][0]
            self.assertEqual((preferred['mac'], preferred['adapter']), (MAC, WIRED))
            for invalid in ({'macs': []}, {'macs': [MAC] * 5}, {'macs': [MAC], 'network': '10.0.0.0/8'}):
                wake.remember(self.state, self.trust, link, invalid)
            with self.assertRaises(ValueError):
                wake.remember(self.state, self.trust, link, {'macs': [MAC, 'ffffffffffff']})
            self.assertEqual(wake.read(path)[self.node], first)
            del interfaces[LAN2]
            with patch('spearmint.peer.wake.time') as clock:
                clock.time.return_value = preferred['seen'] + 100000
                wake.remember(self.state, self.trust, link, {'macs': [BACKUP]})
                interfaces[moved] = NET
                record = wake.read(path)[self.node]
                self.assertEqual(len(list(wake.destinations(record, interfaces, clock.time()))), 4)
                routes = list(wake.destinations(record, interfaces, preferred['seen'] + wake.RETENTION))
                self.assertEqual(routes, [(LOCAL, str(NET.broadcast_address), bytes.fromhex(BACKUP))])
                # Re-open the cache after the wired NIC returns with a different DHCP lease.
                clock.monotonic.return_value = 500
                self.assertTrue(wake.request(self.state, transport(self.state), actor, query)['sent'])
                self.assertEqual([(c.args[0], c.args[2].hex()) for c in send.call_args_list],
                                 [(LOCAL, BACKUP), (moved, MAC), (LOCAL, MAC), (moved, BACKUP)])
                with self.assertRaisesRegex(PeerError, 'wait'):
                    wake.request(self.state, self.manager, actor, query)

    def test_wake_exchange_survives_endpoint_error_and_session_guards(self):
        session = Obj(closed=False, call=AsyncMock(side_effect=[PeerError('BUSY', 'busy'), {'macs': [MAC, BACKUP]}]))
        link = Obj(lan=True, pair=self.pair, local_ip=LOCAL, address=REMOTE, session=session, generation='one')
        self.manager.neighbors[self.node] = link
        service = Obj(state=self.state, manager=self.manager, grove_endpoints=self.manager.grove_endpoints,
                      wake_checked={}, endpoint_cursor=0, connection_for=lambda node: None, work=asyncio.to_thread)
        with (patch.object(wake, 'active_addresses', return_value={LOCAL: NET}),
              patch.object(wake, 'local_mac', return_value=WIFI)):
            asyncio.run(PeerServices.exchange_grove_endpoints(service))
            self.assertEqual(len(wake.read(self.state.directory / wake.FILE)[self.node]['routes']), 2)
            async def ask(params):
                return await self.manager.handle(self.pair, session, wake.METHOD, params)
            self.assertEqual(asyncio.run(ask({})), {'macs': [WIFI]})
            with self.assertRaises(PeerError):
                asyncio.run(ask({'multiple': 1}))
            link.lan = False
            with self.assertRaises(PeerError):
                asyncio.run(ask({}))

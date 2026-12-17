import asyncio
import errno
from ipaddress import ip_network
from pathlib import Path
import socket
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from spearmint import mesh_binding, mesh_enrollment
from spearmint.peer.manager import PeerManager
from spearmint.state import State


class ListenerRecoveryTest(unittest.IsolatedAsyncioTestCase):
    async def test_missing_address_only_allows_system_egress_and_retries_listener(self):
        for automatic, failure, expected in ((True, errno.EADDRNOTAVAIL, True),
                                             (True, 10049, True),
                                             (False, errno.EADDRNOTAVAIL, False),
                                             (True, errno.EADDRINUSE, False)):
            with self.subTest(automatic=automatic, failure=failure):
                pair = SimpleNamespace(bind_ip='192.168.1.47', listen_port=8766, ca_pem=b'root',
                                       local_pem=b'leaf', legacy=False, ingress_only=False)
                manager = PeerManager(State(Path('unused')), 'local')
                manager.use_system_egress = automatic
                pairs = {'remote': pair}
                manager.read_members = Mock(return_value=(pairs, False, {}, {}, True, None, set(), {}))
                manager.admit = Mock(return_value=pairs)
                manager.contexts = Mock(return_value=('server', 'client'))
                manager.statuses = Mock(return_value=[])
                manager.publish = Mock()
                dialled = asyncio.Event()
                listening = asyncio.Event()
                attempts = []

                def bind(_pair):
                    attempts.append(dialled.is_set())
                    if len(attempts) == 1:
                        error = OSError(failure, 'bind failed')
                        if failure == 10049:
                            error.winerror = failure
                        raise error
                    missing = failure in (errno.EADDRNOTAVAIL, 10049)
                    self.assertEqual(manager.unavailable_bind_ip, pair.bind_ip if missing else None)
                    return Mock()

                manager.bind_listener = Mock(side_effect=bind)

                async def dial(*args):
                    dialled.set()
                    await asyncio.Event().wait()
                async def listen(*args):
                    listening.set()
                    await asyncio.Event().wait()
                manager.dial = AsyncMock(side_effect=dial)
                manager.listen = AsyncMock(side_effect=listen)
                task = asyncio.create_task(manager.monitor())
                try:
                    await asyncio.wait_for(listening.wait(), 4)
                    self.assertTrue(manager.listening)
                    self.assertIsNone(manager.listener_error)
                    self.assertIsNone(manager.unavailable_bind_ip)
                    self.assertEqual(manager.dial.await_count, 1)
                    self.assertEqual(manager.publish.call_args_list[0].args[0]['status'], 'error')
                    self.assertEqual(manager.bind_listener.call_count, 2)
                    self.assertEqual(attempts, [False, expected])
                    manager.dial.assert_awaited_once_with(pair, 'client')
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
                self.assertTrue(dialled.is_set())


class MeshBindingTest(unittest.TestCase):
    def test_route_distinguishes_dhcp_address_from_secondary_address_on_same_subnet(self):
        network = ip_network('192.168.1.0/24')
        with (patch.object(mesh_binding, 'active_addresses', return_value={
                  '192.168.1.155': network, '192.168.1.4': network}),
              patch.object(mesh_binding, 'route_addresses', return_value=iter(['192.168.1.4']))):
            self.assertEqual(mesh_binding.listener_address([], '192.168.1.15'), '192.168.1.4')

    def test_dhcp_replacement_precedes_vpn_and_virtual_network_routes(self):
        addresses = {'192.168.213.1': ip_network('192.168.213.0/24'),
                     '192.168.1.4': ip_network('192.168.1.0/24')}
        with (patch.object(mesh_binding, 'active_addresses', return_value=addresses),
              patch.object(mesh_binding, 'route_addresses', return_value=iter(['198.18.0.1'])) as routes):
            self.assertEqual(mesh_binding.listener_address([], '192.168.1.5'), '192.168.1.4')
            routes.assert_not_called()

    def test_os_route_selects_the_routed_interface_after_joining_a_different_lan(self):
        addresses = {'192.168.213.1': ip_network('192.168.213.0/24'),
                     '10.0.3.19': ip_network('10.0.3.0/24')}
        with (patch.object(mesh_binding, 'active_addresses', return_value=addresses),
              patch.object(mesh_binding, 'route_addresses', return_value=iter(['198.18.0.1', '10.0.3.19']))):
            self.assertEqual(mesh_binding.listener_address([], '192.168.1.5'), '10.0.3.19')

    def test_interface_enumeration_ignores_stale_addresses_of_disconnected_adapters(self):
        old = SimpleNamespace(family=socket.AF_INET, address='192.168.1.5', netmask='255.255.255.0')
        new = SimpleNamespace(family=socket.AF_INET, address='10.0.3.19', netmask='255.255.255.0')
        with (patch.object(mesh_binding.psutil, 'net_if_addrs', return_value={'wifi': [old], 'ethernet': [new]}),
              patch.object(mesh_binding.psutil, 'net_if_stats', return_value={
                  'wifi': SimpleNamespace(isup=False), 'ethernet': SimpleNamespace(isup=True)})):
            self.assertEqual(mesh_binding.active_addresses(), {'10.0.3.19': ip_network('10.0.3.0/24')})

    def test_address_discovery_does_not_rebind_a_working_adapter_or_guess_among_unrouted_adapters(self):
        addresses = {'192.168.1.4': ip_network('192.168.1.0/24'),
                     '192.168.213.1': ip_network('192.168.213.0/24')}
        with (patch.object(mesh_binding, 'active_addresses', return_value=addresses),
              patch.object(mesh_binding, 'route_addresses', return_value=iter(['198.18.0.1'])) as routes):
            self.assertEqual(mesh_binding.listener_address([], '192.168.1.4'), '192.168.1.4')
            routes.assert_not_called()
            self.assertIsNone(mesh_binding.listener_address([], '172.16.0.5'))

    def test_enrolled_binding_changes_in_the_running_database_and_fixed_profiles_are_preserved(self):
        work = Path.cwd() / 'work/tmp/test-mesh-binding'
        work.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=work) as tmp:
            state = State(Path(tmp) / 'state')
            state.initialize(lambda: 'owned-fixture')
            local = state.identity()[0]
            mesh = 'b' * 32
            policy = SimpleNamespace(bind_ip='192.168.1.5', mesh=mesh, voters={})
            with state.connect(write=True) as db:
                db.execute('''INSERT INTO mesh_profile (singleton,mesh_id,bind_ip,listen_port,ca_pem,local_pem)
                    VALUES (1,?, '192.168.1.5', 8766,?,?)''', (mesh, b'root', b'leaf'))
            with patch.object(mesh_enrollment, 'listener_address', return_value='192.168.1.4') as choose:
                mesh_enrollment.refresh_binding(state, policy, local)
                choose.assert_not_called()
                with state.connect(write=True) as db:
                    db.execute('INSERT INTO mesh_enrollment_local (singleton,policy,certificate,complete) VALUES (1,?,?,1)',
                               ('owned', b'leaf'))
                mesh_enrollment.refresh_binding(state, SimpleNamespace(**(vars(policy) | {'voters': {local: None}})), local)
                choose.assert_not_called()
                mesh_enrollment.refresh_binding(state, SimpleNamespace(**(vars(policy) | {'mesh': 'c' * 32})), local)
                choose.assert_not_called()
                mesh_enrollment.refresh_binding(state, policy, local)
                choose.assert_called_once()
                mesh_enrollment.refresh_binding(state, policy, local)
                with state.connect(read_only=True) as db:
                    profile = db.execute('SELECT mesh_id,bind_ip,listen_port,ca_pem,local_pem FROM mesh_profile').fetchone()
                    events = db.execute("SELECT reason FROM audit WHERE event='mesh.listener_rebound'").fetchall()
                self.assertEqual(tuple(profile), (mesh, '192.168.1.4', 8766, b'root', b'leaf'))
                self.assertEqual([row[0] for row in events], ['192.168.1.5 -> 192.168.1.4'])

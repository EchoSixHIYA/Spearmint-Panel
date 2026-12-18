"""Exercise port changes on disposable Grove nodes, with sockets restricted to loopback."""
import asyncio
from dataclasses import replace
from pathlib import Path
from secrets import token_hex
import socket
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from spearmint import grove_authorization
from spearmint.peer.grove_endpoints import METHOD as ENDPOINTS
from spearmint.peer.manager import PeerManager
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError, encode, receive
from spearmint.peer.service_setup import LocalAdmin
from spearmint.peer.services import PeerServices
from spearmint.peer.signed import SignedRecord
from spearmint.peer.workspace import Workspace
from test_grove_voters import VoterFixture


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class MeshPortTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.fixture = fixture = VoterFixture(Path(directory.name))
        self.source, self.target = fixture.states[:2]
        self.source_id, self.node = self.source.identity()[0], self.target.identity()[0]
        self.proof = fixture.authorize(self.source, scopes=['voters'])
        self.services_only = fixture.authorize(self.source, scopes=['services'])
        self.remote = PeerServices(self.target, self.node, None, 'fixture', route_mode='adaptive', dial_enabled=False)
        self.manager = self.remote.manager
        self.workspace = self.remote.workspace = Workspace(self.target, self.node, None, None, None, manager=self.manager)
        with self.target.connect(read_only=True) as db:
            self.pair = configured(db, self.source_id)
        opening = PeerManager._open_listener
        loopback = patch.object(PeerManager, '_open_listener', side_effect=lambda _, p: opening('127.0.0.1', p))
        loopback.start()
        self.addCleanup(loopback.stop)
        self.addCleanup(self.manager._discard_listener)

    def params(self, body, proof=None):
        return {'identity': proof or self.proof, 'action': 'mesh-port', 'body': body}

    def request(self, body):
        return self.workspace.dispatch(self.pair, self.params(body), 'voters')

    def test_local_admin_can_change_port_without_editing_remote_or_panel_settings(self):
        admin = LocalAdmin(self.fixture.login(1))
        self.assertEqual(self.workspace.request(admin, 'mesh-port', {})['node_id'], self.node)
        original = self.pair
        change = {'expected_port': 8766, 'port': free_port()}
        self.workspace.request(admin, 'mesh-port', change)
        with self.target.connect(read_only=True) as db:
            current = configured(db, self.source_id)
            self.assertEqual(current.listen_port, change['port'])
            self.assertEqual(current, original)
            self.assertEqual(current.port, original.port)
        with self.source.connect(read_only=True) as db:
            self.assertEqual(configured(db, self.node).listen_port, 8766)

    def test_port_requires_node_administration_and_strict_input(self):
        self.assertEqual(grove_authorization.http_scope('/api/v1/peers/local/workspace/mesh-port'), 'voters')
        with self.assertRaises(PeerError):
            self.workspace.dispatch(self.pair, self.params({}))
        with self.assertRaises(PeerError):
            self.workspace.dispatch(self.pair, self.params({}, self.services_only), 'voters')
        for value in (True, '18766', 65536, 0, 443):
            with self.assertRaises(PeerError) as caught:
                self.request({'expected_port': 8766, 'port': value})
            self.assertEqual(caught.exception.code, 'INVALID_REQUEST')
        with self.assertRaises(PeerError):
            self.request({'expected_port': 8766, 'port': 18766, 'bind_ip': '0.0.0.0'})
        with self.assertRaises(PeerError) as caught:
            self.request({'expected_port': 12345, 'port': 18766})
        self.assertEqual(caught.exception.code, 'MESH_PORT_CHANGED')
        self.assertEqual(self.request({})['port'], 8766)

    def test_remote_mesh_address_and_independent_panel_settings(self):
        from unittest.mock import Mock
        from spearmint.panel_listener import Endpoint
        old = self.request({})
        new = {'port': free_port(), 'bind_ip': '192.168.56.100',
               'expected_port': old['port'], 'expected_bind_ip': old['bind_ip']}
        with self.assertRaises(PeerError):
            self.request(dict(new, expected_bind_ip='192.168.56.90'))
        self.assertEqual(self.request(new)['bind_ip'], new['bind_ip'])
        with self.target.connect(read_only=True) as db:
            self.assertEqual(configured(db, self.source_id).bind_ip, new['bind_ip'])
        panel = self.manager.panel_listener = Mock()
        panel.current = Endpoint('127.0.0.1', 18443, False)
        panel.info.return_value = {'port': 18443}
        self.assertEqual(self.request({'kind': 'panel'})['port'], 18443)
        panel.change.return_value = {'port': 28443}
        change = dict(kind='panel', expected_port=18443, expected_bind_ip='127.0.0.1', expected_https=False,
                      port=28443, bind_ip='192.168.56.100', https=True)
        with self.assertRaises(PeerError):
            self.workspace.dispatch(self.pair, self.params(change, self.services_only), 'voters')
        with self.assertRaises(PeerError):
            self.request(dict(change, https=False))
        with self.assertRaises(PeerError):
            self.request(dict(change, port=new['port']))
        self.assertEqual(self.request(change)['port'], 28443)
        panel.change.assert_called_once_with(panel.current, Endpoint('192.168.56.100', 28443, True))
        self.assertEqual(self.request({})['port'], new['port'])

    def test_occupied_port_and_failed_commit_keep_original_listener(self):
        with socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0))
            occupied.listen()
            change = {'expected_port': 8766, 'port': occupied.getsockname()[1]}
            with self.assertRaises(PeerError) as caught:
                self.request(change)
            self.assertEqual(caught.exception.code, 'MESH_PORT_UNAVAILABLE')
        with patch('spearmint.peer.workspace.audit', side_effect=RuntimeError('rollback')):
            with self.assertRaises(RuntimeError):
                self.request(change)
        self.assertIsNone(self.manager._pending_listener)
        self.assertEqual(self.request({})['port'], 8766)
        self.manager.grove_endpoints.advertise_port = 23456
        self.assertEqual(self.request(change)['advertise_port'], 23456)
        self.assertEqual(self.request(change)['port'], change['port'])
        with self.target.connect(read_only=True) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event='mesh.listener_port_changed'").fetchone()[0], 1)
            self.assertEqual(configured(db, self.source_id).listen_port, change['port'])
        self.assertEqual(self.pair, replace(self.pair, listen_port=change['port']))
        self.assertNotEqual(self.pair, replace(self.pair, port=23456))

    def test_change_over_live_session(self):
        asyncio.run(self.live())

    async def live(self):
        manager = self.manager
        self.remote.rpc_pool = None  # Use the isolated event loop's executor.
        self.remote.rpc_slots = asyncio.Semaphore(2)
        manager.neighbor_ready = manager.neighbor_lost = manager.scheduler = None
        manager.routing_status = None
        original = free_port()
        with self.target.connect(write=True) as db:
            db.execute('UPDATE mesh_profile SET listen_port=?', (original,))
        with self.source.connect(read_only=True) as db:
            outbound = configured(db, self.node)
        client_tls = PeerManager(self.source, self.source_id).contexts(outbound)[1]
        task = asyncio.create_task(manager.monitor())
        writer = None
        try:
            async with asyncio.timeout(45):
                while manager.listener_port != original:
                    if task.done():
                        await task
                    await asyncio.sleep(0.05)
                reader, writer = await asyncio.open_connection('127.0.0.1', original, ssl=client_tls,
                                                               server_hostname=outbound.host)
                writer.write(encode({'type': 'hello', 'protocol_version': 1, 'mesh_id': outbound.mesh_id,
                                     'node_id': self.source_id, 'session_id': token_hex(16),
                                     'capabilities': ['mesh.v2', 'peer.ping']}))
                self.assertEqual((await receive(reader))[0]['node_id'], self.node)

                async def call(method, params):
                    key = token_hex(16)
                    writer.write(encode({'type': 'request', 'id': key, 'method': method, 'params': params}))
                    while True:
                        frame, _ = await receive(reader)
                        if frame['type'] == 'ping':
                            writer.write(encode({'type': 'pong', 'nonce': frame['nonce']}))
                            continue
                        self.assertEqual(frame.get('id'), key)
                        self.assertNotIn('error', frame)
                        return frame['result']

                port = free_port()
                result = await call(self.workspace.port_method, self.params({'port': port, 'expected_port': original}))
                self.assertEqual(result['port'], port)
                while manager.listener_port != port:
                    if task.done():
                        await task
                    await asyncio.sleep(0.05)
                self.assertIsNone(manager._pending_listener)
                self.assertTrue((await call(self.workspace.port_method, self.params({})))['listening'])
                self.assertEqual((await call('peer.ping', {}))['status'], 'ok')
                record = SignedRecord.parse((await call(ENDPOINTS, {}))['records'][0], limit=1024)
                self.assertEqual(record.payload()['port'], port)
                # Linux may keep the local port reserved for this established
                # session. Only a new connection tests whether accept stopped.
                with self.assertRaises(ConnectionRefusedError):
                    await asyncio.open_connection('127.0.0.1', original)
                self.assertEqual((await call('peer.ping', {}))['status'], 'ok')
                _, probe = await asyncio.open_connection('127.0.0.1', port, ssl=client_tls, server_hostname=outbound.host)
                probe.close()
        finally:
            if writer:
                writer.close()
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

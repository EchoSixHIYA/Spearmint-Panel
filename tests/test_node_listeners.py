"""Isolated deployment and live listener checks. All actual binds are loopback."""
import asyncio
import os
from http.client import HTTPConnection, HTTPSConnection
from pathlib import Path
import socket
import ssl
from tempfile import TemporaryDirectory
from threading import Event
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from fastapi import FastAPI
from pydantic import ValidationError
import uvicorn

from spearmint.cli import PanelServer
from spearmint.config import Config
from spearmint.panel_listener import Endpoint, PanelListener
from spearmint.peer.protocol import PeerError
from spearmint.seed_admission import SeedListeners, install_policy
from spearmint.seed_wizard import SSHInput
from spearmint.state import State


def available():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        return probe.getsockname()[1]


class ListenerDefaultsTest(unittest.TestCase):
    def test_defaults_and_overrides(self):
        source = dict(username='test', secret='', host='test.invalid', port=2222)
        self.assertEqual(SSHInput(**source).listeners.model_dump(), {
            'panel_bind': '127.0.0.1', 'panel_port': 18443, 'mesh_bind': '', 'mesh_port': 18766})
        custom = dict(panel_bind='0.0.0.0', panel_port=18444, mesh_bind='10.1.1.3', mesh_port=28766)
        self.assertEqual(SSHInput(**source, listeners=custom).listeners.model_dump(), custom)
        for invalid in ({'panel_port': 18766}, {'panel_port': 443}, {'mesh_port': True},
                        {'mesh_bind': '0.0.0.0'}, {'panel_bind': 'host.invalid'}, {'mesh_port': 65536}):
            with self.assertRaises(ValidationError):
                SSHInput(**source, listeners=invalid)
        with patch.dict(os.environ):
            os.environ.pop('SPEARMINT_ORIGIN', None)
            self.assertEqual(Config.from_env(state_dir=Path.cwd()).origin, 'https://localhost:18443')
        with self.assertRaises(ValueError):
            Endpoint('0.0.0.0', 18443, False)

    def test_exact_host_and_origin_after_a_port_change(self):
        from fastapi import Request
        from fastapi.testclient import TestClient
        from spearmint.app import create_app, require_origin

        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            state = State(root / 'panel')
            state.initialize(lambda: 'fixture-only')
            proxy = 'https://proxy.example.test'
            app = create_app(Config(state.directory, proxy, root / 'web', root / 'docker'))
            listener = PanelListener(state, proxy, '127.0.0.1', 8765, False)
            listener.current = Endpoint('127.0.0.1', 28443, True)
            app.state.panel_listener = listener

            @app.post('/test-origin')
            def check(request: Request):
                require_origin(request)
                return request.state.panel_origin

            direct = 'https://127.0.0.1:28443'
            with TestClient(app, base_url=direct) as client:
                self.assertEqual(client.post('/test-origin', headers={'origin': direct}).json(), direct)
                self.assertEqual(client.post('/test-origin', headers={'origin': proxy}).status_code, 403)
                self.assertEqual(client.post('/test-origin', headers={'host': 'proxy.example.test',
                                                                      'origin': proxy}).json(), proxy)
                self.assertEqual(client.get('/healthz', headers={'host': 'other.example.test:28443'}).status_code, 400)
                self.assertEqual(client.get('/healthz', headers={'host': '127.0.0.1:8765'}).status_code, 400)

    def test_seed_preserves_existing_policy(self):
        policy = SimpleNamespace(id='test', core={})
        existing = SimpleNamespace(id='test', bind_ip='192.168.1.20', listen_port=8766)
        desired = SeedListeners(mesh_bind='192.168.1.10', mesh_port=28766)
        with (patch('spearmint.mesh_enrollment.load_policy', return_value=existing) as load,
              patch('spearmint.mesh_enrollment.read_policy') as read,
              patch('spearmint.mesh_enrollment.enroll') as enroll,
              patch('spearmint.onboarding.write_private') as write):
            state = SimpleNamespace(directory=Path('.'))
            install_policy(state, None, policy, desired)
            write.assert_not_called()
            enroll.assert_called_once_with(state, None, existing, bootstrap=True)
            load.return_value = None
            install_policy(state, None, policy, desired)
            settings = read.call_args.args[0]
            self.assertEqual((settings['bind_ip'], settings['listen_port']), ('192.168.1.10', 28766))


class LivePanelTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.state = State(Path(tmp.name) / 'panel')
        self.state.prepare_directory()
        self.port = available()
        self.origin = 'https://panel.example.test'
        self.listener = PanelListener(self.state, self.origin, '127.0.0.1', self.port, False)
        app = FastAPI()
        app.state.retirement = SimpleNamespace(closed=Event())
        app.state.panel_listener = self.listener

        @app.get('/healthz')
        def health():
            return {'status': 'ok'}

        self.server = PanelServer(uvicorn.Config(app, host='127.0.0.1', port=self.port,
                                                log_level='error', access_log=False))
        self.task = asyncio.create_task(self.server.serve())
        self.addAsyncCleanup(self.close)
        for _ in range(100):
            if self.server.started:
                break
            await asyncio.sleep(0.02)
        self.assertTrue(self.server.started)

    async def close(self):
        self.server.should_exit = True
        await asyncio.wait_for(self.task, 6)

    def health(self, endpoint):
        if endpoint.https:
            context = ssl.create_default_context(cafile=str(self.listener.path.with_name('panel-local.crt')))
            client = HTTPSConnection(endpoint.bind_ip, endpoint.port, timeout=3, context=context)
        else:
            client = HTTPConnection(endpoint.bind_ip, endpoint.port, timeout=3)
        try:
            client.request('GET', '/healthz')
            self.assertEqual(client.getresponse().status, 200)
        finally:
            client.close()

    async def test_live_tls_port_change_and_restart(self):
        original = self.listener.base
        secure = Endpoint(original.bind_ip, original.port, True)
        target = Endpoint('127.0.0.1', available(), True)
        for before, after in ((original, secure), (secure, target)):
            reply = await asyncio.wait_for(asyncio.to_thread(self.listener.change, before, after), 5)
            self.assertTrue(reply['listening'])
            await asyncio.to_thread(self.health, after)
        address = target.bind_ip, target.port
        self.assertIsNone(self.listener.direct_origin('example.invalid', address))
        self.assertEqual(self.listener.direct_origin(f'127.0.0.1:{target.port}', address),
                         f'https://127.0.0.1:{target.port}')
        with self.assertRaises(PeerError):
            await asyncio.to_thread(self.listener.change, secure, original)
        self.assertEqual(PanelListener(self.state, self.origin, '127.0.0.1', self.port, False).current, target)
        self.assertEqual(PanelListener(self.state, self.origin, '127.0.0.1', 28543, False).current.port, 28543)
        with self.assertRaises(OSError):
            await asyncio.to_thread(socket.create_connection, ('127.0.0.1', original.port), 1)

    async def test_backup_and_restore_listener_and_certificate(self):
        from spearmint.maintenance import backup, restore

        await asyncio.to_thread(self.state.initialize, lambda: 'fixture-only')
        target = Endpoint('127.0.0.1', available(), True)
        await asyncio.to_thread(self.listener.change, self.listener.base, target)
        root = self.state.directory.parent
        snapshot = root / 'saved'
        await asyncio.to_thread(backup, self.state, snapshot)
        restored = State(root / 'restored')
        restored.prepare_directory()
        await asyncio.to_thread(restore, restored, snapshot, None)
        saved = PanelListener(restored, self.origin, '127.0.0.1', self.port, False)
        self.assertEqual(saved.current, target)
        for name in ('panel-local.crt', 'panel-local.key'):
            self.assertEqual((restored.directory / name).read_bytes(), (self.state.directory / name).read_bytes())

    async def test_busy_or_failed_persistence_keeps_old_socket(self):
        original = self.listener.base
        with socket.socket() as busy:
            busy.bind(('127.0.0.1', 0))
            busy.listen()
            conflict = Endpoint('127.0.0.1', busy.getsockname()[1], False)
            with self.assertRaises(PeerError):
                await asyncio.to_thread(self.listener.change, original, conflict)
        with patch('spearmint.panel_listener.write_private', side_effect=OSError('fixture')):
            with self.assertRaises(PeerError):
                await asyncio.to_thread(self.listener.change, original, Endpoint('127.0.0.1', available(), False))
        self.assertEqual(self.listener.current, original)
        self.assertFalse(self.listener.path.exists())
        await asyncio.to_thread(self.health, original)

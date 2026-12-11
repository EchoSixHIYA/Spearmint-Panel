"""Workspace metadata and lifecycle regression checks using isolated node state."""
import os
from pathlib import Path
import stat
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import time
import unittest
from unittest.mock import patch

from spearmint import auth, service_boot
from spearmint.catalog import get_service, register
from spearmint.control import Controller
from spearmint.drivers import Observation
from spearmint.peer.protocol import PeerError, ProtocolError, WORKSPACE_CONFIG_METHOD, encode
from spearmint.peer.service_setup import LocalAdmin
from spearmint.peer.workspace import Workspace
from spearmint.state import State


class Driver:
    def inspect(self, service):
        return Observation('stopped')


class WorkspaceTest(unittest.TestCase):
    def setUp(self):
        temporary = Path.cwd() / 'work/tmp/ui-convergence'
        temporary.mkdir(parents=True, exist_ok=True)
        self.temporary = TemporaryDirectory(dir=temporary)
        self.root = Path(self.temporary.name)
        self.state = State(self.root / 'state')
        node = self.state.initialize(lambda: 'fixture')
        with self.state.connect(write=True) as db:
            account = auth.bootstrap_account(db)
            token, csrf = auth.issue_session(db, account, 'fixture', int(time.time()))
        self.actor = LocalAdmin(auth.Actor('admin', 'fixture', auth.digest(token), csrf, account['id'], 'admin', 'node_admin'))
        metrics = SimpleNamespace(snapshot=lambda: {'cpu_percent': 17, 'stale': False}, trend=lambda: {'points': []})
        self.workspace = Workspace(self.state, node, Controller(self.state, {'process': Driver()}), metrics, self.root / 'docker.sock')
        self.service = register(self.state, 'process', 'Workspace regression', '',
            {'argv': [sys.executable, '-c', 'print(1)'], 'cwd': str(self.root), 'stop_timeout': 3, 'command': 'echo fixture'}, managed=True)

    def tearDown(self):
        self.temporary.cleanup()

    def test_metadata_and_host_sampling(self):
        result = self.workspace.request(self.actor, 'detail', {'service_id': self.service.id})
        self.assertEqual(result['command'], 'echo fixture')
        self.assertTrue(result['can_unregister'])
        self.assertFalse(result['can_change_mode'])
        self.assertFalse(result['can_deploy'])
        self.assertIsNone(result['resources']['cpu_percent'])
        self.assertIsNone(result['resources']['gpu']['utilization_percent'])
        sample = self.workspace.request(self.actor, 'host', {'trend': True})
        self.assertEqual(sample['metrics']['cpu_percent'], 17)
        self.assertIn('trend', sample)
        self.assertNotIn('trend', self.workspace.request(self.actor, 'host', {}))

    def test_edit_retry_and_stale_version(self):
        body = {'service_id': self.service.id, 'version': 1, 'name': 'Renamed', 'endpoint': None}
        self.assertEqual(self.workspace.request(self.actor, 'edit', body)['version'], 2)
        self.assertEqual(self.workspace.request(self.actor, 'edit', body)['version'], 2)
        with self.assertRaises(PeerError) as caught:
            self.workspace.request(self.actor, 'edit', {**body, 'name': 'Another change'})
        self.assertEqual(caught.exception.code, 'CONFLICT')

    def test_autostart_is_opt_in_and_enqueues_once_on_the_next_boot(self):
        identifier = self.service.id
        controller = self.workspace.controller
        edit = {'service_id': identifier, 'version': 1, 'name': self.service.name, 'endpoint': None, 'autostart': True}
        self.assertFalse(self.workspace.request(self.actor, 'detail', {'service_id': identifier})['autostart'])
        with patch('spearmint.service_boot.generation', return_value='previous-boot'):
            enabled = self.workspace.request(self.actor, 'edit', edit)
            self.assertTrue(enabled['autostart'])
            self.assertEqual(self.workspace.request(self.actor, 'edit', edit)['version'], 2)
        with self.state.connect() as db:
            self.assertEqual(get_service(db, identifier).runtime_spec(), self.service.runtime_spec())
        self.assertTrue(controller.enqueue_autostart(identifier, 'previous-boot', 0, True))
        self.assertIsNone(controller.claim('process'))
        self.assertTrue(controller.enqueue_autostart(identifier, 'next-boot', 0, True))
        controller.recover()
        with patch('spearmint.service_boot.generation', return_value='next-boot'):
            claimed = controller.claim('process')
        self.assertIsNotNone(claimed)
        operation, _ = claimed
        self.assertEqual(operation['actor'], service_boot.BOOT_ACTOR)
        with self.state.connect(write=True) as db:
            controller.finish(db, operation, 'succeeded', None)
        self.assertTrue(controller.enqueue_autostart(identifier, 'next-boot', 0, True))
        self.assertIsNone(controller.claim('process'))
        detail = self.workspace.request(self.actor, 'detail', {'service_id': identifier})
        self.assertEqual([(item['action'], item['trigger']) for item in detail['operations']], [('start', 'boot')])
        disabled = self.workspace.request(self.actor, 'edit', {**edit, 'version': 2, 'autostart': False})
        self.assertFalse(disabled['autostart'])

    def test_autostart_respects_a_stop_and_discards_a_receipt_from_an_old_boot(self):
        controller = self.workspace.controller
        identifier = self.service.id
        self.workspace.request(self.actor, 'edit', {'service_id': identifier, 'version': 1,
            'name': self.service.name, 'endpoint': None, 'autostart': True})
        self.assertTrue(controller.enqueue_autostart(identifier, 'old-boot', 0, True))
        with patch('spearmint.service_boot.generation', return_value='new-boot'):
            self.assertIsNone(controller.claim('process'))
        now = int(time.time())
        with self.state.connect(write=True) as db:
            controller.enqueue(db, identifier, 'stop', 'manual-stop', 'admin', 'local', now)
            stop = db.execute("SELECT * FROM operation WHERE request_key='manual-stop'").fetchone()
            controller.finish(db, stop, 'succeeded', None)
        self.assertTrue(controller.enqueue_autostart(identifier, 'new-boot', now, True))
        with self.state.connect() as db:
            self.assertEqual(db.execute('SELECT count(*) FROM operation WHERE actor=? AND status=?',
                             (service_boot.BOOT_ACTOR, 'queued')).fetchone()[0], 0)

    def test_service_config_round_trip_preserves_bom_and_crlf_and_rejects_stale_content(self):
        path = self.root / 'frps.toml'
        path.write_bytes(b'\xef\xbb\xbfport = 7000\r\nname = "fixture"\r\n')
        if os.name != 'nt':
            path.chmod(0o640)
        target = {'service_id': self.service.id}
        binding = self.workspace.request(self.actor, 'edit', {**target, 'name': self.service.name, 'version': 1,
            'config_path': './frps.toml'})
        self.assertEqual(binding['config_path'], './frps.toml')
        opened = self.workspace.request(self.actor, 'config-read', target)
        self.assertEqual(Path(opened['path']), path)
        self.assertEqual(opened['content'], 'port = 7000\r\nname = "fixture"\r\n')
        body = {**target, 'version': opened['version'], 'revision': opened['revision'],
                'content': 'port = 7001\nname = "fixture"\n'}
        saved = self.workspace.request(self.actor, 'config-save', body)
        self.assertNotEqual(saved['revision'], opened['revision'])
        self.assertEqual(path.read_bytes(), b'\xef\xbb\xbfport = 7001\r\nname = "fixture"\r\n')
        if os.name != 'nt':
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)
        with self.assertRaises(PeerError) as stale:
            self.workspace.request(self.actor, 'config-save', body)
        self.assertEqual(stale.exception.code, 'CONFIG_CHANGED')
        with self.state.connect() as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event='service.config.saved'").fetchone()[0], 1)
            self.assertEqual(db.execute('SELECT count(*) FROM operation').fetchone()[0], 0)

    def test_config_binding_uses_only_the_declared_file_and_rejects_binary_content(self):
        path = self.root / 'bad.conf'
        path.write_bytes(b'\x00binary')
        target = {'service_id': self.service.id}
        with self.assertRaises(PeerError):
            self.workspace.request(self.actor, 'config-read', {**target, 'path': str(path)})
        binding = self.workspace.request(self.actor, 'edit', {**target, 'name': self.service.name,
            'version': 1, 'config_path': str(path)})
        with self.assertRaises(PeerError) as invalid:
            self.workspace.request(self.actor, 'config-read', target)
        self.assertEqual(invalid.exception.code, 'FILE_UNAVAILABLE')
        result = self.workspace.request(self.actor, 'edit', {**target, 'name': self.service.name,
            'version': binding['version'], 'config_path': ''})
        self.assertIsNone(result['config_path'])
        self.assertEqual(path.read_bytes(), b'\x00binary')

    def test_full_config_request_uses_a_separate_bounded_mesh_method(self):
        request = {'type': 'request', 'id': 'a' * 32, 'method': WORKSPACE_CONFIG_METHOD,
                   'params': {'action': 'config-save', 'body': {'content': '\\' * (64 * 1024)}}}
        self.assertGreater(len(encode(request)), 128 * 1024)
        with self.assertRaises(ProtocolError):
            encode({**request, 'method': Workspace.method})

    def test_stopped_foreground_can_be_unregistered_from_panel(self):
        self.assertEqual(self.workspace.request(self.actor, 'remove', {'service_id': self.service.id, 'version': 1}), {'removed': True})
        with self.assertRaises(PeerError) as caught:
            self.workspace.request(self.actor, 'detail', {'service_id': self.service.id})
        self.assertEqual(caught.exception.code, 'NOT_FOUND')

    def test_service_links_round_trip_and_survive_renaming(self):
        service_id = self.service.id
        links = [
            {'label': '用户面板', 'url': 'http://nas.local:8080/#/home'},
            {'label': '管理后台', 'url': 'https://example.test/admin'},
            {'label': 'API', 'url': 'http://[fd00::1]:8000/api?v=1'},
        ]
        self.assertEqual(self.workspace.request(self.actor, 'detail', {'service_id': service_id})['access_links'], [])
        edit = {'service_id': service_id, 'version': 1, 'name': self.service.name, 'endpoint': None, 'access_links': links}
        result = self.workspace.request(self.actor, 'edit', edit)
        self.assertEqual(result['access_links'], links)
        self.assertEqual(self.workspace.request(self.actor, 'edit', edit)['version'], 2)
        renamed = self.workspace.request(self.actor, 'edit',
            {'service_id': service_id, 'version': 2, 'name': 'Renamed', 'endpoint': None})
        self.assertEqual(renamed['access_links'], links)
        with self.assertRaises(PeerError) as stale:
            self.workspace.request(self.actor, 'edit', {**edit, 'access_links': []})
        self.assertEqual(stale.exception.code, 'CONFLICT')
        self.workspace.request(self.actor, 'edit', {**edit, 'version': 3, 'name': 'Renamed', 'access_links': []})
        self.assertEqual(self.workspace.request(self.actor, 'detail', {'service_id': service_id})['access_links'], [])

    def test_service_links_require_a_complete_web_address(self):
        for url in ('nas.local/admin', 'file:///admin', 'https://'):
            with self.subTest(url=url), self.assertRaises(PeerError) as error:
                self.workspace.request(self.actor, 'edit', {'service_id': self.service.id, 'version': 1,
                    'name': self.service.name, 'endpoint': None, 'access_links': [{'label': 'Admin', 'url': url}]})
            self.assertEqual(error.exception.code, 'INVALID_REQUEST')


if __name__ == '__main__':
    unittest.main()

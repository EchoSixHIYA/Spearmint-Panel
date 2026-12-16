import unittest
from unittest.mock import patch
from pathlib import Path
import test_workspace
from spearmint import service_handoff as host, service_command
from spearmint.catalog import get_service
from spearmint.peer.protocol import PeerError
from spearmint.state import StateError


class WorkloadTest(unittest.TestCase):
    def setUp(self):
        self.f = test_workspace.WorkspaceTest()
        self.f.setUp()
        self.addCleanup(self.f.tearDown)
        self.body = {'service_id': self.f.service.id, 'version': 1}
        for name in ('register', 'start', 'running', 'rollback', 'command'):
            setattr(self, name, self.enterContext(patch.object(host, name)))
        self.enterContext(patch('spearmint.service_removal.process_driver', return_value=test_workspace.Driver()))
        self.enterContext(patch.object(host, 'time'))
        self.enterContext(patch.dict(host.os.environ, USERDOMAIN='LAB', USERNAME='dev'))

    def check_registered(self, expected):
        with self.f.state.connect() as db:
            self.assertEqual(bool(get_service(db, self.body['service_id'])), expected)
        self.command.assert_not_called()

    def test_standalone_success(self):
        self.running.return_value = True
        self.f.workspace.request(self.f.actor, 'handoff', self.body)
        self.check_registered(False)
        self.assertEqual(self.running.call_count, 2)
        self.assertTrue(self.register.call_args.args[1].is_file())
        self.rollback.assert_not_called()

    def test_existing_task_or_stale_version_is_left_alone(self):
        with self.assertRaises(PeerError):
            self.f.workspace.request(self.f.actor, 'handoff', self.body | {'version': 3})
        self.register.assert_not_called()
        self.register.side_effect = OSError()
        with self.assertRaises(PeerError):
            self.f.workspace.request(self.f.actor, 'handoff', self.body)
        self.rollback.assert_not_called()
        self.check_registered(True)

    def test_failed_handoff_keeps_original(self):
        self.running.side_effect = [True, False]
        with self.assertRaises(PeerError):
            self.f.workspace.request(self.f.actor, 'handoff', self.body)
        self.rollback.assert_called_once()
        self.check_registered(True)

    def test_separate_business_tree_and_legacy_script(self):
        state = self.f.state
        path = service_command.write_command_script(state, 'echo test')
        self.assertEqual(path.parent, state.directory / 'workloads' / 'commands')
        legacy = state.directory / 'service-commands' / path.name
        service_command.ensure_command_script(state, {'command': 'echo test', 'command_script': str(legacy)})
        self.assertEqual(legacy.read_bytes(), path.read_bytes())
        with self.assertRaises(StateError):
            host.workload_dir(state, '../other')

    def test_native_descriptors(self):
        self.assertIn(b'%%', host.unit(['/bin/sh', '/data/abc%'], '/data'))
        xml = host.task_xml(['cmd.exe', '/c', 'a&b'], 'C:\\data', 'LAB\\dev', True).decode('utf-16')
        self.assertIn('a&amp;b', xml)
        self.assertIn('LeastPrivilege', xml)
        self.assertIn('LogonTrigger', xml)

import json
import unittest
from unittest.mock import MagicMock, patch
from types import SimpleNamespace
import test_workspace
from spearmint import service_handoff as host, service_command, retirement_host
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
        settings = self.register.call_args.args[1].with_suffix('.json')
        self.assertEqual(json.loads(settings.read_bytes())['spec'], self.f.service.spec)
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
        self.assertFalse(self.register.call_args.args[1].with_suffix('.json').exists())
        self.check_registered(True)

    def test_authority_lost_during_start_rolls_back(self):
        def changed(*args):
            with self.f.state.connect(write=True) as db:
                self.assertTrue(db.execute("SELECT 1 FROM operation WHERE service_id=? AND status='running'",
                                           (self.f.service.id,)).fetchone())
                db.execute('DELETE FROM session')
        self.start.side_effect = changed
        with self.assertRaises(PeerError):
            self.f.workspace.request(self.f.actor, 'handoff', self.body)
        self.rollback.assert_called_once()
        self.check_registered(True)
        with self.f.state.connect(read_only=True) as db:
            self.assertEqual(db.execute('SELECT status FROM operation').fetchone()[0], 'failed')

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

    def test_native_autostart_only_for_the_verified_installation(self):
        with (patch.object(retirement_host, 'WINDOWS', False),
              patch.object(retirement_host, 'sys', SimpleNamespace(frozen=True, platform='linux')),
              patch('spearmint.update_worker.supported') as supported,
              patch.object(retirement_host.subprocess, 'run') as run):
            retirement_host.deactivate(self.f.state)
            supported.assert_not_called()
            supported.return_value = False
            self.assertFalse(retirement_host.native_autostart(self.f.state))
            run.assert_not_called()
            supported.return_value = True
            self.assertTrue(retirement_host.native_autostart(self.f.state))
            self.assertEqual(run.call_args.args[0], ['systemctl', '--user', 'disable', 'spearmint.service'])

    def test_no_host_changes_when_registration_is_missing(self):
        with patch.object(retirement_host, 'native_autostart') as native:
            retirement_host.deactivate(self.f.state)
            native.assert_not_called()

    def test_windows_task_must_match_both_binary_and_state(self):
        from spearmint.windows_seed import quote_task_argument
        state = self.f.state
        binary = self.f.root / 'releases' / ('1' * 40) / 'spearmint.exe'
        action = SimpleNamespace(Type=0, Path=str(binary), WorkingDirectory=str(binary.parent),
                                 Arguments='--state-dir "other" --origin "fixture" serve --port 9010')
        actions = SimpleNamespace(Count=1, Item=lambda _: action)
        task = SimpleNamespace(State=4, Enabled=True, Definition=SimpleNamespace(Actions=actions))
        com = MagicMock()
        with (patch.dict('sys.modules', {'win32com': com, 'win32com.client': com.client}),
              patch('spearmint.windows_seed.existing_task', side_effect=[task, None] * 3)):
            folder = com.client.Dispatch.return_value.GetFolder.return_value
            self.assertFalse(retirement_host.disable_windows(state, binary))
            self.assertTrue(task.Enabled)
            action.Arguments = action.Arguments.replace('"other"', quote_task_argument(str(state.directory)))
            folder.GetTasks.return_value = [SimpleNamespace(Name='Shared', Definition=task.Definition)]
            self.assertFalse(retirement_host.disable_windows(state, binary))
            self.assertTrue(task.Enabled)
            folder.GetTasks.return_value = []
            self.assertTrue(retirement_host.disable_windows(state, binary))
            self.assertFalse(task.Enabled)
            folder.DeleteTask.assert_called_once_with('Spearmint', 0)

    def test_collision_does_not_remove_an_existing_file(self):
        suffix = '.xml' if host.WINDOWS else '.service'
        existing = host.workload_dir(self.f.state, 'handoffs') / ('Standalone-' + self.f.service.id + suffix)
        existing.write_text('owned')
        with self.assertRaises(PeerError):
            self.f.workspace.request(self.f.actor, 'handoff', self.body)
        self.register.assert_not_called()
        self.assertEqual(existing.read_text(), 'owned')
        self.check_registered(True)

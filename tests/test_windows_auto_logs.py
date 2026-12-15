from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from spearmint import auth
from spearmint.catalog import get_service
from spearmint.drivers import HostError, LogSnapshot
from spearmint.peer import service_setup as setup
from spearmint.peer.protocol import PeerError
from spearmint.state import State
from spearmint.windows_services import WindowsServiceDriver


class WindowsLogTest(unittest.TestCase):
    def setUp(self):
        root = Path.cwd() / 'work/tmp/windows-log-tests'
        root.mkdir(parents=True, exist_ok=True)
        temp = TemporaryDirectory(dir=root)
        self.addCleanup(temp.cleanup)
        self.state = State(Path(temp.name) / 'state')
        node = self.state.initialize(lambda: auth.PASSWORD.hash('owned-test-password'))
        self.setup = setup.ServiceSetup(self.state, node, Path(temp.name) / 'docker')
        self.actor = SimpleNamespace(operation_actor='test', address='fixture', require=lambda db: None)
        self.body = setup.Takeover(name='Fixture', target='TestApp', kind='windows')
        self.windows = WindowsServiceDriver(self.state)
        self.enterContext(patch.object(setup, 'available_kinds', return_value=['windows']))
        self.enterContext(patch.object(WindowsServiceDriver, 'management_status', return_value={'ready': True, 'status': 'running'}))

    def test_missing_path_allows_takeover_and_later_file_detection(self):
        with patch.object(WindowsServiceDriver, 'detect_log', return_value=None):
            checked = self.setup.inspect_target(self.body)
            self.assertTrue(checked['automatic_logs'])
            self.assertIsNone(checked['log_path'])
            result = self.setup.take_over(self.actor, self.body)
        with self.state.connect(read_only=True) as db:
            service = get_service(db, result['service']['id'])
        self.assertTrue(service.logs_available and service.managed)
        self.assertNotIn('log_path', service.spec)
        with patch.object(self.windows, 'inspect'), patch.object(self.windows, 'detect_log', return_value=None), \
             patch.object(self.windows, 'open_service', side_effect=HostError('unavailable')), \
             patch('spearmint.windows_services.service_events', return_value=LogSnapshot('event', False)) as events:
            self.assertEqual(self.windows.logs(service, 10).text, 'event')
            events.assert_called_once_with('testapp', None, 10)
        with patch.object(self.windows, 'inspect'), patch.object(self.windows, 'detect_log', return_value='fixture.log'), \
             patch('spearmint.windows_services.application_log', return_value=LogSnapshot('file', False)):
            self.assertEqual(self.windows.logs(service, 10).text, 'file')

    def test_explicit_invalid_file_still_reports_an_error(self):
        with self.assertRaises(PeerError) as problem:
            self.setup.take_over(self.actor, self.body.model_copy(update={'log_path': 'invalid.log'}))
        self.assertEqual(problem.exception.code, 'SERVICE_LOG')

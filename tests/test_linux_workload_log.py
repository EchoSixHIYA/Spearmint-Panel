"""Check shared and per-user systemd journals and private workload capture."""
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from spearmint.drivers import Capture, ProcessDriver
from spearmint.host import HostError, HostTimeout
from spearmint.service_artifacts import ensure_package_executables
from spearmint.state import State
from spearmint.workload_log import LOG_LIMIT, path_for, tail


class WorkloadJournalTest(unittest.TestCase):
    def setUp(self):
        uid = patch('spearmint.drivers.os.getuid', return_value=1234, create=True)
        uid.start()
        self.addCleanup(uid.stop)
        self.driver = ProcessDriver()
        self.service = SimpleNamespace(target='spearmint-workload-' + 'b' * 32 + '.service')

    def test_probe_requires_a_readable_record_for_the_panel_uid(self):
        for result, readable in (
            (Capture(0, b'1234\n', b'', False), True),
            (Capture(0, b'', b'No journal files were found.\n', False), False),
            (Capture(0, b'-- No entries --\n', b'', False), False),
            (Capture(0, b'4321\n', b'', False), False),
            (Capture(0, b'1234', b'', True), False),
            (Capture(1, b'', b'permission denied', False), False),
        ):
            with self.subTest(result=result), patch('spearmint.drivers.capture', return_value=result) as read:
                self.assertEqual(self.driver.journal_readable(), readable)
                args = read.call_args.args[0]
                self.assertNotIn('--user', args)
                self.assertIn('_UID=1234', args)
                self.assertIn('_SYSTEMD_OWNER_UID=1234', args)
                self.assertIn('--output-fields=_UID', args)
                self.assertEqual(args[args.index('-n') + 1], '1')
        with patch('spearmint.drivers.capture', side_effect=HostTimeout('busy')):
            self.assertFalse(self.driver.journal_readable())

    def test_scoped_unit_records_in_any_readable_journal(self):
        with patch.object(self.driver, 'unit', return_value={}) as verify, \
                patch('spearmint.drivers.capture', return_value=Capture(0, b'one\ntwo\n', b'diagnostic\n', False)) as read:
            self.assertEqual(self.driver.logs(self.service, 1).text, 'two\n')
            verify.assert_called_once_with(self.service)
            args = read.call_args.args[0]
            self.assertNotIn('--user', args)
            self.assertNotIn('--system', args)
            self.assertNotIn('+', args)
            self.assertIn('--quiet', args)
            self.assertIn('_UID=1234', args)
            self.assertIn('_SYSTEMD_USER_UNIT=' + self.service.target, args)
            self.assertFalse(read.call_args.kwargs.get('merge'))
            self.assertEqual(args[args.index('-n') + 1], '1')
            read.return_value = Capture(0, b'', b'No journal files were found.\n', False)
            self.assertEqual(self.driver.logs(self.service, 10).text, '')
            read.return_value = Capture(1, b'', b'unavailable', False)
            with self.assertRaises(HostError):
                self.driver.logs(self.service, 10)


@unittest.skipUnless(sys.platform == 'linux', 'POSIX permissions and systemd process adapter')
class LinuxWorkloadTest(unittest.TestCase):
    def setUp(self):
        temp_root = Path.cwd() / 'work/tmp/linux-workload-tests'
        temp_root.mkdir(parents=True, exist_ok=True)
        self.temporary = TemporaryDirectory(dir=temp_root)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = State(self.root / 'state')
        self.state.prepare_directory()
        self.service = SimpleNamespace(id='a' * 32, target='spearmint-workload-' + 'a' * 32 + '.service',
                                       spec={'cwd': str(self.root), 'argv': ['/bin/sh', '-c', 'echo running'], 'stop_timeout': 8})

    def test_permission_repair_keeps_shell_arguments_and_external_files_unchanged(self):
        release = self.root / 'release'
        release.mkdir()
        for name in ('program', 'settings', 'other'):
            entry = release / name
            entry.write_text(name)
            entry.chmod(0o600)
        external = self.root / 'external'
        external.write_text('outside release')
        external.chmod(0o600)
        (release / 'data').symlink_to(self.root, target_is_directory=True)
        commands = f'echo "&&" ./settings; ./program ./settings\n./data/external\n{shlex.quote(str(external))}'
        ensure_package_executables(release, commands)
        self.assertEqual(stat.S_IMODE((release / 'program').stat().st_mode), 0o700)
        for path in (release / 'settings', release / 'other', external):
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

    def test_log_fallback_is_bounded_and_returns_actual_workload_exit_status(self):
        command = 'import sys; print("a" * (256 * 1024 * 6), flush=True); print("last application line", file=sys.stderr); sys.exit(7)'
        result = subprocess.run([sys.executable, '-m', 'spearmint.workload_log', str(self.state.directory),
                                 self.service.id, sys.executable, '-c', command], stdout=subprocess.DEVNULL, timeout=15)
        self.assertEqual(result.returncode, 7)
        path = path_for(self.state.directory, self.service.id)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        self.assertLessEqual(path.stat().st_size, 4 * LOG_LIMIT)
        data, truncated = tail(path)
        self.assertTrue(truncated)
        self.assertTrue(data.endswith(b'last application line\n'))
        driver = ProcessDriver(self.state)
        with patch.object(driver, 'unit', return_value={}):
            self.assertEqual(driver.logs(self.service, 1).text, 'last application line\n')

    def test_only_journal_unavailable_workloads_use_private_capture(self):
        driver = ProcessDriver(self.state)
        for code, data in ((0, str(os.getuid()).encode()), (0, b''), (1, b'')):
            with self.subTest(journal_code=code, output=data), patch.object(driver, 'unit', return_value={}), \
                    patch.object(driver, 'description', return_value='fixture'), \
                    patch('spearmint.drivers.capture', side_effect=[Capture(code, data, b'', False), Capture(0, b'', b'', False)]) as captured:
                driver.start(self.service)
                argv = captured.call_args.args[0]
                launched = argv[argv.index('--') + 1:]
                self.assertEqual(launched[-3:], self.service.spec['argv'])
                self.assertEqual(launched[0], '/bin/sh' if data else sys.executable)
                self.assertEqual('spearmint.workload_log' in launched, not data)

"""Check systemd workloads on hosts where the panel cannot read the user journal."""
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
from spearmint.service_artifacts import ensure_package_executables
from spearmint.state import State
from spearmint.workload_log import LOG_LIMIT, path_for, tail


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
        for code in (0, 1):
            with self.subTest(journal_code=code), patch.object(driver, 'unit', return_value={}), \
                    patch.object(driver, 'description', return_value='fixture'), \
                    patch('spearmint.drivers.capture', side_effect=[Capture(code, b'', b'', False), Capture(0, b'', b'', False)]) as captured:
                driver.start(self.service)
                argv = captured.call_args.args[0]
                launched = argv[argv.index('--') + 1:]
                self.assertEqual(launched[-3:], self.service.spec['argv'])
                self.assertEqual(launched[0], '/bin/sh' if code == 0 else sys.executable)
                self.assertEqual('spearmint.workload_log' in launched, code == 1)

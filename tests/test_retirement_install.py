"""Only private installation fixtures. No system service or scheduled task is changed."""
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from spearmint import retirement_host as host
from spearmint.state import State, StateError


class InstallationTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='spmt-install-')
        self.addCleanup(tmp.cleanup)
        self.home = home = Path(tmp.name)
        self.base = home / '.local/opt/spearmint'
        self.state = State(home / 'isolated')
        self.state.prepare_directory()
        self.release = self.base / 'releases' / ('3' * 40)
        self.exe = self.release / ('spearmint.exe' if host.WINDOWS else 'spearmint')
        for name in ('web/index.html', 'web/assets/main.js', '_internal/build-manifest.json',
                     'build-manifest.json', self.exe.name, 'deployment/spearmint.service'):
            path = self.release / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_text('fixture')
        self.backup = self.release.parent / ('4' * 40)
        self.backup.mkdir()
        (self.backup / 'old').write_bytes(b'rollback')
        self.seal()

    def seal(self):
        manifest = self.release / 'checksums.json'
        raw = json.dumps({p.relative_to(self.release).as_posix(): sha256(p.read_bytes()).hexdigest()
                          for p in self.release.rglob('*') if p.is_file() and p != manifest}).encode()
        manifest.write_bytes(raw)
        self.installed = self.release.name, sha256(raw).hexdigest()

    def inventory(self):
        return host.package_inventory(self.state, self.exe, self.installed)

    def test_no_other_release_or_user_content(self):
        self.assertIn(self.exe, self.inventory())
        with self.assertRaises(StateError):
            host.package_inventory(self.state, self.exe, (self.release.name, '0' * 64))
        extra = self.release / 'business.config'
        extra.write_bytes(b'config')
        with self.assertRaises(ValueError):
            self.inventory()
        self.seal()
        with self.assertRaises(StateError):
            self.inventory()
        self.assertEqual(extra.read_bytes(), b'config')
        self.assertTrue(self.exe.is_file())

    def test_mismatched_ownership(self):
        os.link(self.exe, self.home / 'not-owned')
        with self.assertRaises(StateError):
            self.inventory()
        self.assertTrue(self.exe.exists())

    @unittest.skipUnless(os.name == 'posix', 'Requires POSIX symlinks')
    def test_linux_release(self):
        internal = self.release / '_internal'
        (internal / 'runtime.so.1').write_bytes(b'fixture library')
        (internal / 'runtime.so').symlink_to('runtime.so.1')
        self.seal()
        files = self.inventory()
        current = self.base / 'current'
        current.symlink_to(self.release)
        unit = self.home / '.config/systemd/user/spearmint.service'
        unit.parent.mkdir(parents=True)
        unit.write_bytes(b'custom')
        with (patch.object(Path, 'home', return_value=self.home),
              patch.object(host.subprocess, 'check_output', return_value=str(unit)),
              patch.object(host.subprocess, 'run') as run, patch.object(host, 'native_autostart') as disable):
            self.assertEqual(host.remove_linux(self.state, self.exe, files), 'unconfirmed')
            disable.assert_not_called()
            unit.write_bytes(b'fixture')
            self.assertEqual(host.remove_linux(self.state, self.exe, files), 'removed')
            run.assert_called_once()
        self.assertFalse(unit.exists() or current.is_symlink() or self.release.exists())
        self.assertEqual((self.backup / 'old').read_bytes(), b'rollback')

    @unittest.skipUnless(os.name == 'nt', 'Windows only')
    def test_windows_release_after_image_exit(self):
        shell = shutil.which('pwsh.exe')
        if not shell:
            self.skipTest('PowerShell 7 integration fixture')
        # A tiny inert console process holds only this fixture image open.
        compiler = Path(os.environ['SystemRoot']) / 'Microsoft.NET/Framework64/v4.0.30319/csc.exe'
        if not compiler.is_file():
            self.skipTest('No fixture compiler')
        helper = Path(__file__).resolve().parents[1] / 'deploy/package/finish-retirement.ps1'
        shutil.copyfile(helper, self.release / 'deployment' / helper.name)
        code = self.home / 'fixture.cs'
        code.write_text('class Fixture { static void Main() { System.Console.ReadLine(); } }')
        subprocess.run([str(compiler), '/nologo', '/out:' + str(self.exe), str(code)], check=True, timeout=15)
        self.seal()
        self.inventory()
        (self.base / 'install.lock').touch()
        with ExitStack() as stack:
            stub = stack.enter_context(subprocess.Popen([str(self.exe)], stdin=subprocess.PIPE))
            script = self.release / 'deployment' / helper.name
            ps = stack.enter_context(subprocess.Popen([shell, '-NoProfile', '-NonInteractive',
                '-File', str(script), '-PanelPid', str(stub.pid), '-PackageHash', self.installed[1]],
                cwd=self.base, stdin=subprocess.PIPE, stdout=subprocess.PIPE))
            try:
                self.assertEqual(ps.stdout.readline().strip(), b'ready')
                ps.stdin.write(b'unregistered\n')
                ps.stdin.flush()
                self.assertTrue(self.exe.is_file())
            finally:
                stub.communicate(input=b'\n', timeout=10)
            self.assertEqual(ps.wait(timeout=30), 0)
            path = self.release.parent / f'{self.release.name}.retirement-{stub.pid}.json'
            self.assertEqual(json.loads(path.read_bytes())['installation'], 'removed')
            self.assertFalse(self.release.exists())
            self.assertEqual((self.backup / 'old').read_bytes(), b'rollback')

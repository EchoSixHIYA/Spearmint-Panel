"""Only isolated package trees and disposable node snapshots."""
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from spearmint import maintenance, release_retention as retention
from spearmint.state import State, StateError


class ReleaseRetentionTest(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.home = Path(folder.name)
        self.base = self.home / 'managed'
        self.state = State(self.home / 'state')
        self.node = self.state.initialize(lambda: 'unused')
        self.older, self.previous, self.active = (self.package(c) for c in 'abc')
        self.jobs = self.home / 'state-update-backups'
        self.legacy = self.home / 'managed-migration-backups'
        self.jobs.mkdir()
        self.legacy.mkdir()
        self.keep = {self.active.name}
        probe = patch.object(retention, 'protected_versions', side_effect=lambda _: self.keep.copy())
        probe.start()
        self.addCleanup(probe.stop)

    def package(self, letter):
        path = self.base / 'releases' / (letter * 40)
        manifest = json.dumps({'commit': path.name, 'os': 'windows' if retention.WINDOWS else 'linux',
                               'format': 'native-executable-with-runtime-and-web'})
        exe = 'spearmint.exe' if retention.WINDOWS else 'spearmint'
        files = {}
        for name in [exe, 'web/index.html', 'web/assets/app.js', 'build-manifest.json', '_internal/build-manifest.json']:
            file = path / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_text(manifest)
            files[name] = sha256(file.read_bytes()).hexdigest()
        (path / 'checksums.json').write_text(json.dumps(files))
        return path

    def snapshot(self, path, state=None):
        maintenance.backup(state or self.state, path)
        return maintenance.verify_backup(path)['backup_sha256']

    def clean(self, backup=None, digest=None, running=True):
        return retention.rotate(self.state, self.active, self.node, self.previous.name, running, backup, digest)

    def test_first_upgrade_then_repeat_and_rotate(self):
        old = self.legacy / 'before-preview79-123abcde-20261221-233519'
        self.snapshot(old)
        job = self.jobs / ('1' * 32)
        self.snapshot(job)
        snapshot = self.legacy / 'before-preview83-cccccccc-20261222-100000'
        digest = self.snapshot(snapshot)
        # Neither timestamps nor sorting the directory names proves success.
        self.package('f')
        report = self.clean(snapshot, digest)
        self.assertEqual((report['releases'], report['backups'], report['deferred']), (2, 2, []))
        self.assertFalse(old.exists())
        self.assertFalse(job.exists())
        self.assertEqual(set(self.active.parent.iterdir()), {self.active, self.previous})
        self.assertEqual(maintenance.verify_backup(snapshot)['backup_sha256'], digest)
        self.previous = self.active
        self.assertEqual(self.clean()['previous'], 'b' * 40)
        self.active = self.package('d')
        self.keep = {self.active.name}
        new = self.jobs / ('2' * 32)
        self.clean(new, self.snapshot(new), running=False)
        self.assertFalse(snapshot.exists())
        self.assertEqual(set(self.active.parent.iterdir()), {self.active, self.previous})
        self.assertTrue(new.exists())

    def test_recovery_or_bad_replacement_leaves_fallback_and_backups_intact(self):
        old = self.jobs / ('1' * 32)
        self.snapshot(old)
        new = self.jobs / ('2' * 32)
        self.snapshot(new)
        for name in ('upgrade-recovery', 'upgrade-recovery.json'):
            record = self.base / name
            record.touch()
            with self.assertRaises(StateError):
                self.clean()
            record.unlink()
        with self.assertRaises(StateError):
            self.clean(new, '0' * 64)
        with self.assertRaises(StateError):
            self.clean(running=False)
        (self.previous / 'web/index.html').write_text('damaged')
        with self.assertRaises(ValueError):
            self.clean()
        self.assertTrue(old.exists() and new.exists() and self.older.exists())
        self.assertFalse((self.base / 'healthy-release.json').exists())

    def test_stopped_candidate_never_replaces_last_running_version(self):
        self.clean()
        confirmed = self.active
        self.previous = self.package('d')
        self.active = self.package('e')
        self.keep = {self.active.name}
        report = self.clean(running=False)
        self.assertEqual(report['previous'], confirmed.name)
        self.assertEqual(set(self.active.parent.iterdir()), {confirmed, self.active})

    def test_unknown_entries_other_nodes_and_active_versions_are_protected(self):
        self.keep.add(self.older.name)
        manual = self.legacy / 'my-manual-backup'
        self.snapshot(manual)
        foreign = State(self.home / 'other')
        foreign.initialize(lambda: 'unused')
        other = self.jobs / ('1' * 32)
        self.snapshot(other, foreign)
        data = self.jobs / ('2' * 32)
        self.snapshot(data)
        (data / 'user.conf').write_text('keep')
        mixed = self.package('d')
        (mixed / 'user.conf').write_text('keep')
        changed = self.package('e')
        (changed / 'web/index.html').write_text('modified')
        new = self.jobs / ('3' * 32)
        report = self.clean(new, self.snapshot(new))
        self.assertEqual(len(report['deferred']), 4)
        self.assertEqual((report['releases'], report['backups']), (0, 0))
        for p in [manual, other, data, mixed, changed, self.older]:
            self.assertTrue(p.is_dir())
        self.assertEqual((mixed / 'user.conf').read_text(), 'keep')
        self.assertEqual(maintenance.verify_backup(data)['node_id'], self.node)

    def test_external_backup_and_directory_links(self):
        retained = self.jobs / ('1' * 32)
        self.snapshot(retained)
        outside = self.home / 'operator-copy'
        self.clean(outside, self.snapshot(outside))
        self.assertTrue(outside.exists() and retained.exists())
        linked = self.active.parent / ('d' * 40)
        try:
            linked.symlink_to(self.previous, target_is_directory=True)
        except OSError:
            self.skipTest('Directory symlink not available')
        report = self.clean()
        self.assertEqual(report['deferred'][0][0], linked.name)
        self.assertTrue(linked.is_symlink() and self.previous.is_dir())

"""Rotate installer-owned files under the install lock, after the Web health check."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import sys

import psutil

from .config import Config
from .maintenance import verify_backup
from .package_files import CHECKSUMS, read_checksums
from .platforms import WINDOWS
from .retirement_cleanup import regular
from .retirement_host import package_inventory, remove_inventory
from .state import State, StateError
from .update_worker import INSTALLED_RELEASE, read_record, write_record


COMMIT = re.compile('[a-f0-9]{40}')
JOB = re.compile('[a-f0-9]{32}')
# Historical developer installs used before-<build label>-<short commit or timestamp>.
MIGRATION = re.compile(r'before-(?:[a-z0-9-]+-)?(?:[a-f0-9]{7,8}(?:-\d+)?|\d{8}-\d{6})')
ERRORS = (OSError, ValueError, TypeError, KeyError, RuntimeError, sqlite3.Error)


def inventory(state: State, root: Path):
    regular(root, directory=True)
    regular(root / 'build-manifest.json')
    regular(root / CHECKSUMS)
    manifest = read_record(root / 'build-manifest.json')
    if (not isinstance(manifest, dict) or manifest.get('commit') != root.name
            or manifest.get('os') != ('windows' if WINDOWS else 'linux')
            or manifest.get('format') != 'native-executable-with-runtime-and-web'):
        raise StateError('Unknown release layout')
    exe = root / ('spearmint.exe' if WINDOWS else 'spearmint')
    return package_inventory(state, exe, (root.name, sha256(read_checksums(root / CHECKSUMS)).hexdigest()))


def protected_versions(active: Path) -> set[str]:
    releases = active.parent
    keep = {active.name}
    if WINDOWS:
        import win32com.client
        scheduler = win32com.client.Dispatch('Schedule.Service')
        scheduler.Connect()
        running = False
        for task in scheduler.GetFolder('\\').GetTasks(1):
            actions = task.Definition.Actions
            for index in range(1, actions.Count + 1):
                action = actions.Item(index)
                if action.Type != 0 or not action.Path:
                    continue
                exe = Path(os.path.expandvars(action.Path))
                if exe.parent.parent == releases:
                    keep.add(exe.parent.name.lower())
                    if exe == active / 'spearmint.exe' and task.State == 4 and ' serve ' in action.Arguments:
                        running = True
        if not running:
            raise StateError('The scheduled panel changed')
    else:
        current = releases.parent / 'current'
        if not current.is_symlink() or current.resolve(strict=True) != active:
            raise StateError('The active release changed')
    # Long-lived service supervisors may still execute an older binary.
    for proc in psutil.process_iter(['exe']):
        if path := proc.info['exe']:
            exe = Path(path)
            if exe.is_relative_to(releases):
                keep.add(exe.relative_to(releases).parts[0].lower())
    return keep


def backup_inventory(path: Path, node: str):
    regular(path, directory=True)
    files = {child: regular(child) for child in path.iterdir()}
    manifest = read_record(path / 'manifest.json')
    if not isinstance(manifest, dict) or manifest.get('node_id') != node:
        raise StateError('Backup belongs to another node')
    snapshot = State(path)
    names = {'manifest.json', snapshot.database.name, snapshot.key_path.name, *manifest.get('extra_files', {})}
    if {file.name for file in files} != names:
        raise StateError('Unexpected backup contents')
    return files, verify_backup(path)


def backup_roots(state: State, base: Path):
    directory = state.directory
    yield directory.with_name(directory.name + '-update-backups'), JOB
    if base.name == 'managed' and directory == base.parent / 'state':
        yield base.parent / 'managed-migration-backups', MIGRATION


def rotate(state: State, active: Path, node: str, previous: str, was_running: bool,
           backup: Path | None, digest: str | None) -> dict:
    releases = active.parent
    base = releases.parent
    regular(releases, directory=True)
    if (releases.name != 'releases' or not COMMIT.fullmatch(active.name) or not COMMIT.fullmatch(previous)
            or os.path.lexists(base / 'upgrade-recovery') or os.path.lexists(base / 'upgrade-recovery.json')
            or state.identity()[0] != node):
        raise StateError('Unconfirmed upgrade or pending recovery')
    keep = protected_versions(active)
    marker = base / 'healthy-release.json'
    last = read_record(marker)
    if last is not None and (not isinstance(last, dict) or last.get('node') != node):
        raise StateError('Unexpected release history')
    # Do not promote a stopped, staged or failed build just because its files
    # are newer. Older installers have no marker yet, but record successful jobs.
    fallback = previous
    if previous == active.name or not was_running:
        if last:
            fallback = last['previous'] if last['active'] == active.name else last['active']
        else:
            installed = read_record(state.directory / 'grove-updates' / INSTALLED_RELEASE)
            if previous == active.name or not installed or installed['commit'] != previous:
                raise StateError('No confirmed previous release')
    if not COMMIT.fullmatch(fallback) or fallback == active.name:
        raise StateError('Invalid previous release')
    inventory(state, releases / fallback)
    keep.add(fallback)
    report = dict(active=active.name, previous=fallback, releases=0, backups=0, deferred=[])
    roots = dict(backup_roots(state, base))
    # Only rotate snapshots when the installer has supplied and checked a
    # replacement for the exact version we are keeping. Never touch exports.
    replace_backup = (previous == fallback and backup is not None and backup.parent in roots
                      and roots[backup.parent].fullmatch(backup.name))
    if replace_backup:
        regular(backup.parent, directory=True)
        _, verified = backup_inventory(backup, node)
        if not verified['restore_compatible'] or verified['backup_sha256'] != digest:
            raise StateError('The replacement backup changed')
    write_record(marker, dict(node=node, active=active.name, previous=fallback))

    def remove(path, files, kind):
        if remove_inventory(path, files) != 'removed':
            raise StateError('File changed during cleanup')
        report[kind] += 1

    for path in list(releases.iterdir()):
        if path.name in keep or not COMMIT.fullmatch(path.name):
            continue
        try:
            remove(path, inventory(state, path), 'releases')
        except ERRORS as error:
            report['deferred'].append([path.name, type(error).__name__])
    if replace_backup:
        for root, pattern in roots.items():
            if not os.path.lexists(root):
                continue
            try:
                regular(root, directory=True)
                paths = list(root.iterdir())
            except ERRORS as error:
                report['deferred'].append([root.name, type(error).__name__])
                continue
            for path in paths:
                if path == backup or not pattern.fullmatch(path.name):
                    continue
                try:
                    files, _ = backup_inventory(path, node)
                    remove(path, files, 'backups')
                except ERRORS as error:
                    report['deferred'].append([path.name, type(error).__name__])
    return report


def finish_upgrade(active: Path, args: list[str]) -> int:
    try:
        node, previous, running, backup, digest, *directory = args
        config = Config.from_env(state_dir=Path(directory[0]) if directory else None)
        result = rotate(State(config.state_dir), active, node, previous, running == 'true',
                        None if backup == '-' else Path(backup), digest)
        print('SPEARMINT_RETENTION=' + json.dumps(result, separators=(',', ':')))
        return int(bool(result['deferred']))
    except Exception as error:
        print(f'Upgrade cleanup deferred: {error}', file=sys.stderr)
        return 1

"""Explicit opt-in integration run. One disposable program, no network."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import time

from spearmint import auth, service_handoff as host
from spearmint.catalog import get_service, register
from spearmint.service_command import command_spec
from spearmint.service_removal import unregister
from spearmint.state import State

PROGRAM = """
import os, time
from pathlib import Path
until = time.monotonic() + 45
while time.monotonic() < until and not Path('stop').exists():
    Path('beat').write_text(str(os.getpid()))
    time.sleep(.2)
"""


def absent(name):
    if host.WINDOWS:
        from spearmint.windows_seed import existing_task
        with host.scheduler_folder() as manager:
            return existing_task(manager.GetFolder('\\'), name) is None
    result = subprocess.run(['systemctl', '--user', 'show', name, '-p', 'LoadState', '--value'],
                            capture_output=True, timeout=8)
    return result.stdout.strip() == b'not-found'


def live(work, previous=None):
    for _ in range(40):
        try:
            pid = int((work / 'beat').read_text())
            if pid != previous:
                return pid
        except (ValueError, OSError):
            pass
        time.sleep(.2)
    raise AssertionError('Test heartbeat did not start')


def stop(work, name):
    (work / 'stop').touch()
    for _ in range(20):
        if not host.running(name):
            return
        time.sleep(.25)
    raise AssertionError('Test heartbeat did not exit')


def exercise(root, manager=None):
    state = State(root / 'private')
    state.initialize(lambda: 'fixture')
    with state.connect(write=True) as db:
        account = auth.bootstrap_account(db)
        token, csrf = auth.issue_session(db, account, 'fixture', int(time.time()))
    actor = auth.Actor('admin', 'fixture', auth.digest(token), csrf, account['id'], 'admin', 'node_admin')
    work = root / '业务 files'
    work.mkdir()
    (work / 'probe.py').write_text(PROGRAM)
    argv = [os.path.abspath(sys.executable), '-B', 'probe.py']
    cmd = subprocess.list2cmdline(argv) if host.WINDOWS else 'exec ' + shlex.join(argv)
    spec = command_spec(cmd, str(work), 5, None, state=state)
    service = register(state, 'process', 'isolated heartbeat', '', spec, managed=True)
    name = 'Standalone-' + service.id + ('' if host.WINDOWS else '.service')
    is_absent = manager.absent if manager else absent
    assert is_absent(name)
    engine = 'test XML runner, no scheduler' if manager else host.kind(service)
    print(json.dumps({'phase': 'before', 'manager': engine, 'name': name}), flush=True)
    try:
        try:
            unregister(state, service.id, actor=actor, version=service.version, handover=True)
        except Exception as exc:
            with state.connect(read_only=True) as db:
                assert get_service(db, service.id) is not None
                assert db.execute("SELECT status FROM operation WHERE service_id=?", (service.id,)).fetchone()[0] == 'failed'
            print(json.dumps({'phase': 'registration-preserved', 'reason': str(exc)}), flush=True)
            if isinstance(exc.__cause__, subprocess.CalledProcessError):
                print(exc.__cause__.stderr.decode('oem' if host.WINDOWS else 'utf8', errors='replace'), flush=True)
            raise
        with state.connect(read_only=True) as db:
            assert get_service(db, service.id) is None
            assert db.execute("SELECT 1 FROM audit WHERE event='service.handed_off'").fetchone()
        assert host.running(name)
        settings = state.directory / 'workloads' / 'handoffs' / ('Standalone-' + service.id + '.json')
        assert json.loads(settings.read_bytes())['spec'] == spec
        first = live(work)
        before = (work / 'beat').stat().st_mtime_ns
        time.sleep(.65)
        assert (work / 'beat').stat().st_mtime_ns > before
        stop(work, name)
        (work / 'stop').unlink()
        host.start(name, False)
        second = live(work, first)
        assert host.running(name)
        print(json.dumps({'phase': 'detached', 'first': first, 'restarted': second}), flush=True)
        stop(work, name)
    finally:
        (work / 'stop').touch()
        if not is_absent(name):
            host.rollback(name)
        assert is_absent(name)
        print(json.dumps({'phase': 'removed', 'name': name}), flush=True)


class XMLRunner:
    """Exercise the actual generated cmd script even on CI without task registration rights."""
    def __init__(self):
        self.tasks = {}
        self.process = None

    def absent(self, name):
        return name not in self.tasks

    def register(self, name, file):
        from xml.etree import ElementTree
        action = ElementTree.parse(file).find('.//{*}Exec')
        self.tasks[name] = tuple(action.findtext('{*}' + field)
                                 for field in ('Command', 'Arguments', 'WorkingDirectory'))

    def start(self, name, automatic):
        exe, arguments, cwd = self.tasks[name]
        assert not automatic and not self.running(name)
        self.process = subprocess.Popen(subprocess.list2cmdline([exe]) + ' ' + arguments, cwd=cwd)

    def running(self, name):
        return self.process is not None and self.process.poll() is None

    def rollback(self, name):
        if self.process:
            self.process.wait(timeout=50)
        del self.tasks[name]


if __name__ == '__main__':
    if (sys.argv[1:] not in (['--isolated'], ['--isolated', '--xml-runner'])
            or not __debug__ or sys.prefix == sys.base_prefix):
        raise SystemExit('Run from the test virtual environment with --isolated')
    with tempfile.TemporaryDirectory(prefix='spmt-handoff-') as directory:
        if '--xml-runner' in sys.argv:
            from unittest.mock import patch
            assert host.WINDOWS
            runner = XMLRunner()
            with patch.multiple(host, register=runner.register, start=runner.start,
                                running=runner.running, rollback=runner.rollback):
                exercise(Path(directory), runner)
        else:
            exercise(Path(directory))

"""Bounded output capture when a systemd user can run units but cannot read their journal."""
import os
from pathlib import Path
import re
from selectors import DefaultSelector, EVENT_READ
import signal
import subprocess
import sys

from .state import StateError, private_path


LOG_LIMIT = 256 * 1024


def path_for(state_directory: Path, service_id: str) -> Path:
    if not re.fullmatch(r'[a-f0-9]{32}', service_id):
        raise StateError('Invalid service identity')
    return state_directory / f'workload-{service_id}' / 'workload.log'


def tail(path: Path) -> tuple[bytes, bool]:
    private_path(path.parent, 0o700, directory=True)
    private_path(path, 0o600)
    with path.open('rb') as stream:
        size = stream.seek(0, os.SEEK_END)
        stream.seek(max(0, size - LOG_LIMIT))
        return stream.read(LOG_LIMIT), size > LOG_LIMIT


def launch(state_directory: str, service_id: str, *argv: str) -> int:
    state = Path(state_directory)
    private_path(state, 0o700, directory=True)
    path = path_for(state, service_id)
    path.parent.mkdir(mode=0o700, exist_ok=True)
    private_path(path.parent, 0o700, directory=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, 'r+b', buffering=0) as log:
        private_path(path, 0o600)

        def record(data):
            size = log.seek(0, os.SEEK_END)
            if size + len(data) > 4 * LOG_LIMIT:
                log.seek(size - LOG_LIMIT)
                retained = log.read(LOG_LIMIT)
                log.seek(0)
                log.truncate()
                log.write(retained)
            log.write(data)
            try:
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
            except BrokenPipeError:
                pass

        # systemd signals the whole control group. Keep collecting while the child shuts down.
        signal.signal(signal.SIGTERM, lambda *_: None)
        env = os.environ.copy()
        if getattr(sys, 'frozen', False):
            env.pop('LD_LIBRARY_PATH', None)
            if original := env.pop('LD_LIBRARY_PATH_ORIG', None):
                env['LD_LIBRARY_PATH'] = original
        try:
            child = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
        except OSError as error:
            record(f'{error}\n'.encode('utf-8', 'replace'))
            return 126
        with child.stdout as stream, DefaultSelector() as selector:
            descriptor = stream.fileno()
            os.set_blocking(descriptor, False)
            selector.register(descriptor, EVENT_READ)
            while child.poll() is None and selector.get_map():
                if selector.select(.2):
                    data = os.read(descriptor, 8192)
                    if data:
                        record(data)
                    else:
                        selector.unregister(descriptor)
            result = child.wait()
            # Drain already written bytes without following descendants that inherited the pipe.
            for _ in range(LOG_LIMIT // 8192):
                if not selector.select(0):
                    break
                data = os.read(descriptor, 8192)
                if not data:
                    break
                record(data)
        return result if result >= 0 else 128 - result


if __name__ == '__main__':
    raise SystemExit(launch(*sys.argv[1:]))

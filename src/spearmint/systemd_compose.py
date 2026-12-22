"""Read-only observations of Compose projects started by a system unit.

Never source an environment file or run the unit's command. The unit remains
the sole control target, including when Compose replaces its containers.
"""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import json
import os
import re
import shlex
from time import monotonic

from .host import HostError, capture, docker_command
from .workload_log import LOG_LIMIT

PROJECT = 'com.docker.compose.project'
FORMAT = ('[{{json .ID}},{{json .Names}},{{json .State}},{{json .Status}},'
          '{{json (.Label "com.docker.compose.project")}},'
          '{{json (.Label "com.docker.compose.oneoff")}}]')
MAX_LOG_SOURCES = 32


def project(unit):
    """Only associate a local Compose up with an unambiguous project name."""
    raw = unit.get('ExecStart', '')
    if raw.count('argv[]=') != 1:
        return None
    try:
        argv = shlex.split(raw.partition('argv[]=')[2].partition(' ; ')[0])
    except ValueError:
        return None
    if not argv:
        return None
    binary = os.path.basename(argv.pop(0))
    if binary == 'docker' and argv[:1] == ['compose']:
        argv.pop(0)
    elif binary != 'docker-compose':
        return None
    name = None
    while argv:
        flag = argv.pop(0)
        if flag == 'up':
            if not any(arg in ('-d', '--detach') for arg in argv):
                return None
            # The directory name can differ from a project declared in .env
            # or compose.yaml. Never guess which project's logs to expose.
            return name if name and re.fullmatch('[a-z0-9][a-z0-9_-]{0,127}', name) else None
        option, equals, value = flag.partition('=')
        if option not in ('-f', '--file', '--env-file', '--profile', '--project-directory', '-p', '--project-name'):
            return None
        if not equals:
            if not argv:
                return None
            value = argv.pop(0)
        if option in ('-p', '--project-name'):
            name = value
    return None


def members(socket, name):
    argv, env = docker_command(socket)
    result = capture([*argv, 'container', 'ls', '--all', '--no-trunc', '--filter',
                      'label=' + PROJECT + '=' + name, '--format', FORMAT],
                     timeout=2, limit=128 * 1024, env=env)
    if result.code or result.truncated:
        raise HostError('Cannot query Compose containers')
    rows = []
    for line in result.stdout.splitlines():
        try:
            uid, label, state, status, group, oneoff = json.loads(line)
            if (not re.fullmatch('[0-9a-f]{64}', uid) or not re.fullmatch('[a-zA-Z0-9][a-zA-Z0-9_.-]*', label)
                    or not isinstance(state, str) or not isinstance(status, str) or group != name):
                raise ValueError
            if str(oneoff).lower() != 'true':
                rows.append((uid, label, state, status))
        except (TypeError, ValueError) as exc:
            raise HostError('Invalid Compose container metadata') from exc
    return argv, env, rows


def summary(socket, name):
    try:
        _, _, rows = members(socket, name)
    except HostError:
        return 'Docker Compose · ' + name + ' · ?', None
    running = sum(state == 'running' for _, _, state, _ in rows)
    health = None
    if not running or running != len(rows) or any('(unhealthy)' in row[3] for row in rows):
        health = 'unhealthy'
    elif any('health: starting' in row[3] for row in rows):
        health = 'starting'
    elif all('(healthy)' in row[3] for row in rows):
        health = 'healthy'
    return f'Docker Compose · {name} · {running}/{len(rows)}', health


def timestamp(line):
    try:
        return datetime.fromisoformat(line.partition(' ')[0].replace('Z', '+00:00')).timestamp()
    except (ValueError, OverflowError, OSError):
        return 0


def combined_logs(socket, name, tail, journal):
    """Use immutable container IDs. A slow/broken source cannot discard the journal."""
    argv, env, rows = members(socket, name)
    if not rows:
        if journal is None:
            raise HostError('No Compose logs available')
        return journal
    from .drivers import LogSnapshot, format_log_snapshot
    deadline = monotonic() + 3

    def read(row):
        uid, label, _, _ = row
        if (remaining := deadline - monotonic()) < .1:
            return None
        try:
            data = capture([*argv, 'container', 'logs', '--timestamps', '--tail', str(tail), '--', uid],
                           env=env, timeout=remaining, limit=LOG_LIMIT, merge=True)
            return label, format_log_snapshot(data, tail, 'Cannot read Compose logs')
        except HostError:
            return None

    with ThreadPoolExecutor(max_workers=4, thread_name_prefix='compose-log') as pool:
        results = list(pool.map(read, rows[:MAX_LOG_SOURCES]))
    sources = [item for item in results if item]
    truncated = len(sources) < len(rows)
    if journal is not None:
        sources.append(('systemd', journal))
    if not sources:
        raise HostError('No Compose logs available')
    lines = []
    for label, source in sources:
        truncated |= source.truncated
        for line in source.text.splitlines():
            lines.append((timestamp(line), f'[{label}] {line}\n'))
    lines.sort(key=lambda pair: pair[0])
    content = ''.join(line for _, line in lines[-tail:]).encode('utf-8')
    return LogSnapshot(content[-LOG_LIMIT:].decode('utf-8', 'ignore'),
                       truncated or len(lines) > tail or len(content) > LOG_LIMIT)

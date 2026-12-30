"""Edit a stopped, registered command. Keep one fallback until first successful start."""
from dataclasses import replace
import json
import time

from .catalog import get_service, require_idle
from .host import HostError
from .peer.projection import publish
from .peer.protocol import PeerError
from .service_command import command_spec
from .state import StateError, audit


COMMAND_FIELDS = ('command', 'command_script', 'argv')
STABLE_SECONDS = 2


def _stopped(driver, service):
    observed = driver.inspect(service)
    if observed.status not in {'stopped', 'failed'} or observed.pid:
        raise PeerError('CONFLICT', '请先停止程序，确认进程退出后再修改启动命令。')
    if hasattr(driver, 'prepare_change'):
        driver.prepare_change(service)


def _write(db, service, spec, *, bump=True):
    version = service.version + int(bump)
    if not db.execute('UPDATE service SET spec=?,version=? WHERE id=? AND version=?',
                      (json.dumps(spec, sort_keys=True), version, service.id, service.version)).rowcount:
        raise StateError('启动配置已变化，请刷新后重新编辑。')
    if bump:
        publish(db, service.id)
    return replace(service, version=version, spec=spec)


def save(state, controller, identity, body):
    if (body.keys() != {'service_id', 'version', 'command'} or type(body['version']) is not int
            or not isinstance(body['command'], str) or not isinstance(body['service_id'], str)):
        raise PeerError('INVALID_REQUEST', '请核对启动命令和服务版本。')
    command = body['command']
    if not command.strip() or '\0' in command or len(command.encode()) > 8192:
        raise PeerError('INVALID_REQUEST', '启动命令不能为空，最多 8 KiB。')
    with state.lock('maintenance.lock', exclusive_now=True):
        with state.connect(read_only=True) as db:
            service = require_idle(db, body['service_id'])
            if not service.editable_command or db.execute(
                    'SELECT 1 FROM service_protection WHERE service_id=?', (service.id,)).fetchone():
                raise PeerError('DENIED', '此程序不支持修改启动命令。')
            if service.version != body['version']:
                raise PeerError('CONFLICT', '启动配置已变化，请刷新后重新编辑。')
        driver = controller.drivers['process']
        _stopped(driver, service)
        candidate = command_spec(command, service.spec['cwd'], service.spec['stop_timeout'],
                                 service.spec.get('endpoint'), state=state)
        with state.connect(write=True) as db:
            identity['authorize'](db)
            current = require_idle(db, service.id)
            if current.version != service.version or db.execute(
                    'SELECT 1 FROM service_protection WHERE service_id=?', (service.id,)).fetchone():
                raise PeerError('CONFLICT', '启动配置已变化，请刷新后重新编辑。')
            # A concurrent start could have completed while the script was being prepared.
            observed = driver.inspect(current)
            if observed.status not in {'stopped', 'failed'} or observed.pid:
                raise PeerError('CONFLICT', '请先停止程序，确认进程退出后再修改启动命令。')
            if command != current.spec['command']:
                fallback = current.spec.get('command_fallback') or {k: current.spec[k] for k in COMMAND_FIELDS}
                spec = {**current.spec, **candidate, 'command_fallback': fallback}
                if command == fallback['command']:
                    spec.pop('command_fallback')
                current = _write(db, current, spec)
                audit(db, identity['actor'], identity['source'], 'service.command.saved', current.id)
    controller.observe(current)
    return {'version': current.version, 'command_unverified': 'command_fallback' in current.spec}


def start(state, driver, service, operation, before):
    """The normal operation queue owns the service through verification and rollback."""
    try:
        driver.apply(service, operation['action'], before)
        deadline = time.monotonic() + 15
        stable = None
        while True:
            observed = driver.inspect(service)
            if observed.status in {'failed', 'stopped', 'missing'}:
                raise HostError(observed.message or '程序启动后退出。')
            now = time.monotonic()
            if observed.status == 'running':
                stable = stable or now
                if now - stable >= STABLE_SECONDS:
                    break
            else:
                stable = None
            if now >= deadline:
                raise HostError('无法确认程序持续运行。')
            time.sleep(.2)
    except Exception as failure:
        try:
            # Never replace a live or unidentified process on an ambiguous timeout.
            _stopped(driver, service)
        except (HostError, PeerError, OSError, StateError):
            return service, 'uncertain', '无法确认进程已退出，未回滚启动命令，请核对状态。'
        status, message = 'failed', '启动失败，已恢复原命令。' + str(failure)[:500]
    else:
        status, message = 'succeeded', '新启动命令已生效。'
    with state.connect(write=True) as db:
        current = get_service(db, service.id)
        if not current or current.version != service.version:
            raise StateError('启动配置已变化，未覆盖后续修改。')
        spec = current.spec.copy()
        fallback = spec.pop('command_fallback')
        if status == 'failed':
            spec.update(fallback)
        updated = _write(db, current, spec, bump=status == 'failed')
        event = 'service.command.rolled_back' if status == 'failed' else 'service.command.verified'
        audit(db, operation['actor'], operation['source'], event, current.id)
    return updated, status, message

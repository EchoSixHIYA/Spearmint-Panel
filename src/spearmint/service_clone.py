"""Bounded snapshots of registered applications for cross-node deployment."""
from dataclasses import dataclass, replace
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import re
import shutil
import stat
from threading import Event, Thread
import time
import zipfile

from . import service_boot, service_config_file
from .build_info import deployment_host
from .catalog import get_service, require_idle
from .deployment_location import owns_code
from .deployment_options import options
from .peer.credentials import NODE_ID
from .peer.protocol import PeerError, wire_b64
from .peer.service_setup import acting_as
from .platforms import WINDOWS, capabilities
from .service_artifacts import MAX_EXPANDED, MAX_FILES, MAX_UPLOAD, docker_arguments
from .state import StateError, audit


def platform_id():
    return deployment_host(capabilities(), 0)['target']


def relative_config(value):
    if value is None:
        return None
    if (not isinstance(value, str) or not value.isprintable() or not 0 < len(value) <= 1024
            or '\\' in value or ':' in value or any(part in {'', '.', '..'} for part in value.split('/'))):
        raise StateError('克隆配置文件必须位于应用目录中。')
    return value


def validate_clone(value, node_id, kind):
    if (not isinstance(value, dict) or value.keys() != {'node', 'service', 'platform', 'autostart', 'stop_timeout', 'config_path', 'image_id'}
            or not isinstance(value['node'], str) or not NODE_ID.fullmatch(value['node']) or value['node'] == node_id
            or not isinstance(value['service'], str) or not re.fullmatch('[a-f0-9]{32}', value['service'])
            or type(value['autostart']) is not bool or type(value['stop_timeout']) is not int or not 1 <= value['stop_timeout'] <= 30
            or kind not in ('docker', 'package')):
        raise StateError('无效的克隆参数。')
    if not value['platform'] or value['platform'] != platform_id():
        raise StateError('克隆要求源节点与目标节点的操作系统和 CPU 架构相同。')
    relative_config(value['config_path'])
    if kind == 'docker':
        if value['config_path'] or not re.fullmatch(r'sha256:[a-f0-9]{64}', str(value['image_id'])):
            raise StateError('此容器缺少可核对的镜像，或依赖外部配置文件。')
    elif value['image_id'] is not None:
        raise StateError('程序包不能指定容器镜像。')


def apply_settings(spec, clone):
    spec['stop_timeout'] = clone['stop_timeout']
    if clone['config_path']:
        path = Path(spec['cwd']) / relative_config(clone['config_path'])
        if not path.is_file():
            raise StateError('克隆后的配置文件不存在，已停止启动。')
        spec['config_path'] = clone['config_path']


def enable_boot(state, service):
    # A failed first start must never be retried at boot without review.
    spec = dict(service.spec, autostart=True, autostart_set_boot=service_boot.generation())
    with state.connect(write=True) as db:
        if get_service(db, service.id) != service:
            raise StateError('克隆服务的登记已变化。')
        db.execute('UPDATE service SET spec=? WHERE id=?', (json.dumps(spec, sort_keys=True), service.id))
    return replace(service, spec=spec)


def existing_code(command):
    """Accept only a literal leading directory change. Never evaluate the source shell."""
    match = re.fullmatch(r'cd[ \t]+(?:/d[ \t]+)?("[^"\r\n]+"|[^&|;\r\n]+?)[ \t]*(?:&&|\r?\n)(.+)',
                         command.strip(), re.I | re.S)
    if not match:
        raise StateError('已有代码需以单独的 cd 绝对路径或 cd /d 绝对路径开头，才能确定要复制的目录。')
    raw, command = match.groups()
    if raw.startswith(('"', "'")) and raw.endswith(raw[0]):
        raw = raw[1:-1]
    elif any(char.isspace() for char in raw):
        raise StateError('请将含空格的代码目录放在引号中。')
    if not Path(raw).is_absolute() or any(ch in raw for ch in '$%!*?\x60<>|;&"') or not command.strip():
        raise StateError('请使用固定绝对路径指定服务目录。')
    return Path(raw), command.strip()


def config_name(service, root, settings):
    declared = service.spec.get('config_path')
    if not declared:
        return None
    path = service_config_file.location(service, declared).resolve(strict=True)
    if not path.is_file():
        raise StateError('声明的配置文件不可用。')
    if path.is_relative_to(root):
        return relative_config(path.relative_to(root).as_posix())
    directory = service.spec.get('deployment', {}).get('directory')
    if owns_code(service) and directory:
        data = Path(directory) / 'data'
        for name in settings['data_paths']:
            destination = data if name == 'data' else data / name
            if path.is_relative_to(destination) and (root / name).resolve() == destination:
                return relative_config((Path(name) / path.relative_to(destination)).as_posix())
    raise StateError('声明的配置文件在代码目录及其持久化目录之外，请先将其移入服务目录。')


def plan(manager, service):
    spec = service.spec
    if not service.managed or service.existing_system_service or not spec.get('command'):
        raise StateError('该服务没有可复制的代码目录和启动命令，无法克隆接管的系统服务或容器。')
    settings = options(spec.get('deployment_options'))
    command = spec['command']
    image_id = root = config = None
    if service.driver == 'docker':
        image_id = spec.get('deployment', {}).get('image_id')
        args = docker_arguments(command, image_override='__image__')
        if not owns_code(service) or not image_id or spec.get('config_path') or any(
                item.startswith(('-v', '--volume', '--mount', '--env-file', '--label-file', '--device'))
                for item in args[:args.index('__image__')]):
            raise StateError('仅支持有镜像记录、无需外部文件或手动挂载卷的单容器。')
    else:
        if owns_code(service):
            root = Path(spec['cwd']).resolve(strict=True)
            directory = Path(spec['deployment'].get('directory') or manager.apps / spec['deployment']['app'])
            releases = directory.resolve(strict=True) / 'releases'
            if (not root.is_relative_to(releases) or root == releases
                    or root != Path(spec['cwd']).absolute()):
                raise StateError('无法确定当前部署的代码目录。')
        else:
            root, command = existing_code(command)
            root = root.resolve(strict=True)
            settings = options({'data_paths': []})
            state = manager.state.directory.resolve()
            system = Path(os.environ['SystemRoot']) if WINDOWS else Path('/etc')
            if (len(root.parts) < (2 if WINDOWS else 3) or root == Path.home().resolve() or state.is_relative_to(root)
                    or root.is_relative_to(state) or root.is_relative_to(system.resolve())
                    or root.parent in {Path('/home'), Path('/Users')} or root.name in {'.ssh', '.gnupg', '.aws'}):
                raise StateError('请指定独立的应用目录，不能复制系统、用户主目录或面板数据目录。')
            command = re.sub(r'^(?:[.][/\\])?\.venv[/\\](?:bin|Scripts)[/\\]python(?:3(?:\.\d+)?)?(?:\.exe)?(?=\s)',
                             'python', command, count=1, flags=re.I)
        if not root.is_dir():
            raise StateError('服务代码目录不存在。')
        config = config_name(service, root, settings)
        for text in (command, settings['prepare'], settings['readiness']['command']):
            if str(root) in text:
                raise StateError('命令中仍包含源机的绝对代码路径，请先改为相对路径。')
    clone = {'node': manager.node_id, 'service': service.id, 'platform': platform_id(),
             'autostart': spec.get('autostart') is True, 'stop_timeout': spec.get('stop_timeout', 8),
             'config_path': config, 'image_id': image_id}
    kind = 'docker' if service.driver == 'docker' else 'package'
    validate_clone(clone, '', kind)
    result = {'name': service.name, 'version': service.version, 'kind': kind, 'command': command,
              'directory': str(root) if root else None, 'options': settings, 'clone': clone}
    result['fingerprint'] = fingerprint(result)
    return result


def fingerprint(details):
    return sha256(json.dumps({k: v for k, v in details.items() if k != 'fingerprint'}, sort_keys=True).encode()).hexdigest()


def snapshot(service, plan, path, cancelled):
    root = Path(plan['directory'])
    config = plan['clone']['config_path']
    data_paths = {Path(name) for name in plan['options']['data_paths']}
    count = expanded = 0
    saved = set()

    def check():
        if cancelled.is_set():
            raise StateError('已取消克隆。')
        if output.tell() > MAX_UPLOAD:
            raise StateError('克隆包超过 1 GiB。')
        if output.tell() > budget:
            raise StateError('源节点暂存空间不足。')

    def write(source, relative):
        nonlocal count, expanded
        check()
        info = source.lstat()
        count += 1
        if (stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or source.resolve(strict=True) != source or stat.S_ISDIR(info.st_mode) and source.is_mount()):
            raise StateError(f'代码包含链接或挂载点，无法复制 {relative}。')
        if count > MAX_FILES or expanded + info.st_size > MAX_EXPANDED:
            raise StateError('克隆内容超过 4 GiB 或 100000 项。')
        name = 'app/' + relative.as_posix()
        if stat.S_ISDIR(info.st_mode):
            archive.mkdir(name)
            walk(source)
            return
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise StateError(f'无法复制特殊文件或硬链接 {relative}。')
        expanded += info.st_size
        with source.open('rb') as stream:
            if not os.path.samestat(info, os.fstat(stream.fileno())):
                raise StateError('打包期间文件已被替换，请重试。')
            entry = zipfile.ZipInfo.from_file(source, name, strict_timestamps=False)
            entry.compress_type = zipfile.ZIP_DEFLATED
            with archive.open(entry, 'w', force_zip64=True) as destination:
                remaining = info.st_size
                while remaining:
                    check()
                    chunk = stream.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise StateError('打包期间文件已变化，请重试。')
                    destination.write(chunk)
                    remaining -= len(chunk)
        current = source.stat()
        if not os.path.samestat(info, current) or (info.st_size, info.st_mtime_ns) != (current.st_size, current.st_mtime_ns):
            raise StateError('打包期间文件已变化，请重试。')
        saved.add(relative.as_posix())

    def walk(directory):
        for source in sorted(directory.iterdir()):
            relative = source.relative_to(root)
            if relative in data_paths or source.name in {'.git', '.venv', '__pycache__', '.pytest_cache', 'logs', '.ssh', '.gnupg', '.aws'}:
                continue
            if source.suffix.lower() in {'.log', '.pyc'} or source.name.startswith('.spearmint-config-'):
                continue
            write(source, relative)

    budget = shutil.disk_usage(path.parent).free - 32 * 1024 * 1024
    if budget <= 0:
        raise StateError('源节点暂存空间不足。')
    with path.open('xb') as output, zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        walk(root)
        if config and config not in saved:
            if config != config_name(service, root, plan['options']):
                raise StateError('打包期间声明的配置文件已变化。')
            write((root / config).resolve(strict=True), Path(config))
        if not saved:
            raise StateError('服务目录没有可克隆的程序文件。')
    if path.stat().st_size > MAX_UPLOAD:
        raise StateError('克隆包超过 1 GiB。')
    with path.open('rb') as stream:
        return {'size': path.stat().st_size, 'sha256': file_digest(stream, 'sha256').hexdigest()}


@dataclass
class Export:
    owner: tuple
    fingerprint: str
    path: Path
    touched: float
    cancel: Event
    thread: Thread | None = None
    result: dict | None = None


class Exports:
    """Only the same Grove operator and originating panel can fetch the snapshot."""
    def __init__(self, manager):
        self.manager = manager
        self.entries = {}

    def request(self, actor, action, body, chunk_size):
        manager = self.manager
        if action in {'clone-plan', 'clone-open'}:
            if body.keys() != ({'service_id'} if action == 'clone-plan' else {'job', 'service_id', 'fingerprint'}):
                raise StateError('请核对源服务。')
            if not isinstance(body['service_id'], str) or not re.fullmatch(r'[0-9a-f]{32}', body['service_id']):
                raise StateError('无效的源服务标识。')
            with manager.state.connect(read_only=True) as db:
                service = require_idle(db, body['service_id'])
            details = plan(manager, service)
            if action == 'clone-plan':
                return details
            if details['fingerprint'] != body['fingerprint'] or details['kind'] != 'package':
                raise StateError('源服务已变化，请重新核对。')
        elif action not in {'clone-status', 'clone-read', 'clone-close'}:
            raise StateError('克隆操作无效。')
        key = body.get('job')
        path = manager.path(key).with_suffix('.clone')
        identity = acting_as(actor)
        owner = (identity['actor'], identity['source'])
        entry = self.entries.get(key)
        if entry and entry.owner != owner:
            raise PeerError('DENIED', '请使用发起克隆的账号和面板。')
        if action == 'clone-open':
            if entry is None:
                if len(self.entries) >= 2 or manager.stopping.is_set():
                    raise PeerError('BUSY', '源节点正在准备其他服务的克隆包。')
                with manager.state.connect(write=True) as db:
                    actor.require(db)
                    audit(db, *owner, 'service.clone.export', service.id, reason=key)
                entry = Export(owner, details['fingerprint'], path, time.monotonic(), Event())
                self.entries[key] = entry
                entry.thread = Thread(target=self.prepare, args=(entry, service, details), daemon=True)
                entry.thread.start()
            elif entry.fingerprint != details['fingerprint']:
                raise StateError('克隆请求已变化。')
        if action == 'clone-close':
            if entry:
                self.drop(key, entry)
            return {}
        if entry is None or entry.cancel.is_set():
            raise PeerError('NOT_FOUND', '克隆包已过期，请重新克隆。')
        entry.touched = time.monotonic()
        if action == 'clone-read':
            offset = body.get('offset')
            if (type(offset) is not int or offset < 0 or offset % chunk_size or not entry.result
                    or offset >= entry.result.get('size', 0)):
                raise StateError('克隆分块无效。')
            with entry.path.open('rb') as stream:
                stream.seek(offset)
                data = stream.read(chunk_size)
            return {'data': wire_b64(data), 'sha256': sha256(data).hexdigest()}
        return entry.result or {'status': 'packing'}

    def prepare(self, entry, service, details):
        try:
            result = snapshot(service, details, entry.path, entry.cancel)
            with self.manager.state.connect(read_only=True) as db:
                if require_idle(db, service.id).version != service.version:
                    raise StateError('打包期间服务已变更，请重试。')
            entry.result = {'status': 'ready', **result}
        except Exception as error:
            entry.result = {'status': 'failed', 'error': str(error)[:256]}
        finally:
            if entry.cancel.is_set() or entry.result['status'] != 'ready':
                entry.path.unlink(missing_ok=True)

    def drop(self, key, entry):
        entry.cancel.set()
        if not entry.thread.is_alive():
            entry.path.unlink(missing_ok=True)
            del self.entries[key]

    def reap(self):
        for key, entry in list(self.entries.items()):
            if entry.cancel.is_set() or time.monotonic() - entry.touched > 300:
                self.drop(key, entry)

    def shutdown(self):
        for key, entry in list(self.entries.items()):
            entry.cancel.set()
            entry.thread.join(timeout=5)
            self.drop(key, entry)

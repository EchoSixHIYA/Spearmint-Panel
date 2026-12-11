"""Read and replace a configuration file declared for a registered service."""
from contextlib import suppress
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import stat
from tempfile import NamedTemporaryFile

from .peer.protocol import PeerError
from .platforms import WINDOWS, sync_directory


TEXT_LIMIT = 64 * 1024
BOM = b'\xef\xbb\xbf'
BINARY = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')


def location(service, value: str) -> Path:
    try:
        if not value or not value.isprintable() or len(value) > 1024:
            raise ValueError
        path = Path(value).expanduser()
        if path.is_absolute():
            return path
        cwd = service.spec.get('cwd')
        if not cwd or path.anchor:
            raise PeerError('INVALID_REQUEST', '请填写目标节点上的绝对路径。')
        return Path(cwd) / path
    except (ValueError, RuntimeError) as error:
        raise PeerError('INVALID_REQUEST', '配置文件路径无效。') from error


def snapshot(path: Path) -> tuple[bytes, os.stat_result]:
    if not stat.S_ISREG(path.stat().st_mode):
        raise PeerError('FILE_UNAVAILABLE', '请选择普通文本文件。')
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0))
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise PeerError('FILE_UNAVAILABLE', '请选择普通文本文件。')
        data = stream.read(TEXT_LIMIT + 1)
        if len(data) > TEXT_LIMIT:
            raise PeerError('FILE_UNAVAILABLE', '配置文件最多支持 64 KiB。')
        return data, info


def decode(data: bytes) -> str:
    try:
        content = data.decode('utf-8-sig')
    except UnicodeDecodeError as error:
        raise PeerError('FILE_UNAVAILABLE', '配置文件需使用 UTF-8 编码。') from error
    if BINARY.search(content):
        raise PeerError('FILE_UNAVAILABLE', '配置文件包含二进制内容。')
    return content


def revision(path: Path, data: bytes, info: os.stat_result) -> str:
    identity = f'{info.st_dev}:{info.st_ino}:{info.st_mtime_ns}:{info.st_mode}'.encode()
    return sha256(os.fsencode(path) + b'\0' + identity + b'\0' + data).hexdigest()


def read(service) -> dict:
    declared = service.spec.get('config_path')
    if not declared:
        raise PeerError('FILE_UNAVAILABLE', '请先声明配置文件路径。')
    path = location(service, declared).resolve(strict=True)
    data, info = snapshot(path)
    return {'path': str(path), 'content': decode(data), 'version': service.version, 'revision': revision(path, data, info)}


def replace_windows(path: Path, temporary: Path) -> None:
    import ctypes
    from ctypes import wintypes

    backup = temporary.with_suffix('.previous')
    replace = ctypes.WinDLL('kernel32', use_last_error=True).ReplaceFileW
    replace.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD, wintypes.LPVOID, wintypes.LPVOID]
    replace.restype = wintypes.BOOL
    if not replace(str(path), str(temporary), str(backup), 0, None, None):
        error = ctypes.WinError(ctypes.get_last_error())
        if not path.exists() and backup.exists():
            os.replace(backup, path)
        raise error
    with suppress(OSError):
        backup.unlink(missing_ok=True)


def save(service, expected: str, content: str) -> dict:
    declared = service.spec.get('config_path')
    if not declared:
        raise PeerError('FILE_UNAVAILABLE', '请先声明配置文件路径。')
    requested = location(service, declared)
    path = requested.resolve(strict=True)
    old, info = snapshot(path)
    if revision(path, old, info) != expected:
        raise PeerError('CONFIG_CHANGED', '文件已被其他操作修改，请重新打开后再保存。')
    if not os.access(path, os.W_OK):
        raise PeerError('FILE_UNAVAILABLE', '目标节点的面板账号没有此文件的写入权限。')
    if BINARY.search(content):
        raise PeerError('INVALID_REQUEST', '配置文件内容包含无效字符。')
    previous = decode(old)
    content = content.replace('\r\n', '\n')
    if '\r\n' in previous and '\n' not in previous.replace('\r\n', ''):
        content = content.replace('\n', '\r\n')
    data = (BOM if old.startswith(BOM) else b'') + content.encode('utf-8')
    if len(data) > TEXT_LIMIT:
        raise PeerError('INVALID_REQUEST', '配置文件最多支持 64 KiB。')
    if old == data:
        return {'path': str(path), 'content': previous, 'version': service.version, 'revision': expected}
    with NamedTemporaryFile(prefix='.spearmint-config-', dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(data)
            if not WINDOWS:
                target = os.fstat(stream.fileno())
                if (target.st_uid, target.st_gid) != (info.st_uid, info.st_gid):
                    os.fchown(stream.fileno(), info.st_uid, info.st_gid)
                shutil.copystat(path, temporary)
                os.utime(temporary, None)
            stream.flush()
            os.fsync(stream.fileno())
            stream.close()
            current, refreshed = snapshot(path)
            if requested.resolve(strict=True) != path or revision(path, current, refreshed) != expected:
                raise PeerError('CONFIG_CHANGED', '文件已被其他操作修改，请重新打开后再保存。')
            if WINDOWS:
                replace_windows(path, temporary)
            else:
                os.replace(temporary, path)
            sync_directory(path.parent)
        finally:
            stream.close()
            temporary.unlink(missing_ok=True)
    return {'path': str(path), 'content': content, 'version': service.version, 'revision': revision(path, data, path.stat())}

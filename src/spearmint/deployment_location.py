"""Code ownership and directories for Spearmint-created applications."""
import json
from pathlib import Path

from .onboarding import write_private
from .platforms import secure_private
from .state import StateError, private_path

MARKER = '.spearmint-application.json'


def workload_dir(state, name):
    """Business-owned trees stay in place across upgrades and panel retirement."""
    if name not in {'apps', 'commands', 'envs', 'handoffs'}:
        raise StateError('Invalid workload directory')
    root = state.directory / 'workloads'
    for path in (root, root / name):
        if path.is_symlink() or path.is_junction():
            raise StateError('业务目录不可使用链接或目录联接。')
        try:
            path.mkdir(mode=0o700)
        except FileExistsError:
            pass
        else:
            secure_private(path, 0o700)
        private_path(path, 0o700, directory=True)
    return root / name


def owns_code(service):
    deployment = service.spec.get('deployment', {})
    return bool(service.managed and not service.existing_system_service and
                (deployment.get('source') == 'managed' or deployment.get('kind') in {'package', 'docker'}))


def location(value, default):
    if not isinstance(value, str) or len(value) > 1024 or '\0' in value:
        raise StateError('请填写有效的部署目录。')
    path = Path(value.strip()).expanduser() if value.strip() else default
    if not path.is_absolute():
        raise StateError('部署目录使用目标节点上的绝对路径。')
    return path.resolve()


def claim(path, default, app, node, *, create=False):
    """A custom location must be empty or already belong to this application."""
    expected = {'app': app, 'node': node}
    marker = path / MARKER
    if marker.exists():
        if json.loads(marker.read_text(encoding='utf-8')) != expected:
            raise StateError('部署目录已由另一个服务使用。')
    elif path != default.resolve() and path.exists() and (not path.is_dir() or any(path.iterdir())):
        raise StateError('部署目录已有文件，请选择空目录，或使用“登记已有代码”。')
    if create:
        path.mkdir(parents=True, exist_ok=True, mode=0o700)
        if not marker.exists():
            write_private(marker, json.dumps(expected).encode())

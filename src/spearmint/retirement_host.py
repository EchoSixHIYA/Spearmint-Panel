"""Remove only this panel's verified native installation on orderly retirement."""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from threading import Thread

from .platforms import WINDOWS
from .package_files import CHECKSUMS, read_checksums, verify_package
from .retirement_cleanup import finalize, regular
from .state import StateError


def disable_windows(state, executable):
    import win32com.client
    from .windows_seed import existing_task, quote_task_argument

    scheduler = win32com.client.Dispatch('Schedule.Service')
    scheduler.Connect()
    folder = scheduler.GetFolder('\\')
    key = sha256(str(state.directory).casefold().encode()).hexdigest()[:12]
    prefix = '--state-dir ' + quote_task_argument(str(state.directory)) + ' --origin '
    matches = []
    for name in ('Spearmint', 'Spearmint-' + key):
        task = existing_task(folder, name)
        if task is None or task.State != 4:
            continue
        actions = task.Definition.Actions
        if actions.Count != 1:
            continue
        action = actions.Item(1)
        if (action.Type == 0 and Path(action.Path) == executable and
                Path(action.WorkingDirectory) == executable.parent and
                action.Arguments.startswith(prefix) and ' serve ' in action.Arguments):
            matches.append((name, task))
    if len(matches) == 1:
        name, task = matches[0]
        # Another installation can share the release even when its task is stopped.
        for other in folder.GetTasks(1):
            if other.Name.casefold() == name.casefold():
                continue
            actions = other.Definition.Actions
            for i in range(1, actions.Count + 1):
                action = actions.Item(i)
                if action.Type == 0 and Path(action.Path) == executable:
                    return False
        task.Enabled = False
        if task.Enabled:
            return False
        folder.DeleteTask(name, 0)
        return True
    return False


def native_autostart(state):
    from .update_worker import supported

    if not getattr(sys, 'frozen', False):
        return False
    if WINDOWS:
        exe = Path(sys.executable).resolve()
        if (exe.name.lower() == 'spearmint.exe' and exe.parent.parent.name == 'releases'
                and re.fullmatch(r'[a-f0-9]{40}', exe.parent.name)):
            return disable_windows(state, exe)
    elif sys.platform == 'linux' and supported():
        subprocess.run(['systemctl', '--user', 'disable', 'spearmint.service'], timeout=8, check=True,
                       capture_output=True, stdin=subprocess.DEVNULL)
        return True
    return False


def package_inventory(state, exe, installed):
    commit, digest = installed
    root = exe.parent
    if (not re.fullmatch('[a-f0-9]{40}', commit or '') or root.name != commit
            or root.parent.name != 'releases' or not digest
            or exe.name != ('spearmint.exe' if WINDOWS else 'spearmint')
            or root.is_relative_to(state.directory.resolve()) or state.directory.resolve().is_relative_to(root)):
        raise StateError('Cannot establish ownership of the running release')
    regular(root.parent, directory=True)
    regular(root, directory=True)
    raw = read_checksums(root / CHECKSUMS)
    if sha256(raw).hexdigest() != digest:
        raise StateError('Package changed since startup')
    verify_package(root, root, exe.name)
    files = {}
    checksums = json.loads(raw)
    for name in [*checksums, CHECKSUMS]:
        if name not in (exe.name, CHECKSUMS, 'build-manifest.json', 'LICENSE', 'DEPLOYMENT.md',
                        'DEPLOYMENT.en.md') and not name.startswith(('_internal/', 'deployment/', 'LICENSES/', 'web/')):
            raise StateError('Unrecognized release layout')
        path = root / name
        for parent in path.parents:
            regular(parent, directory=True)
            if parent == root:
                break
        if not WINDOWS and path.is_symlink() and name.startswith('_internal/'):
            # Linux PyInstaller can produce relative aliases to its bundled libraries.
            # Only unlink the alias itself, never traverse it to remove a target.
            target = path.resolve(strict=True)
            if (os.path.isabs(os.readlink(path)) or not target.is_relative_to(root / '_internal')
                    or checksums.get(target.relative_to(root).as_posix()) != checksums[name]):
                raise StateError('Unexpected library alias')
            files[path] = os.readlink(path)
        else:
            files[path] = regular(path)
    return files


def remove_linux(state, exe, files):
    root = exe.parent
    current = Path.home() / '.local/opt/spearmint/current'
    unit = Path.home() / '.config/systemd/user/spearmint.service'
    regular(unit)
    template = root / 'deployment/spearmint.service'
    if (not current.is_symlink() or current.resolve() != root or root.parent != current.parent / 'releases'
            or template not in files or unit.read_bytes() != template.read_bytes()):
        return 'unconfirmed'
    fragment = subprocess.check_output(['systemctl', '--user', 'show', 'spearmint.service',
                                        '-p', 'FragmentPath', '--value'], timeout=5, text=True)
    if Path(fragment.strip()) != unit or not native_autostart(state):
        return 'unconfirmed'
    unit.unlink()
    subprocess.run(['systemctl', '--user', 'daemon-reload'], timeout=8, check=True, capture_output=True)
    if not current.is_symlink() or current.resolve() != root:
        return 'changed'
    current.unlink()
    return remove_inventory(root, files)


def remove_inventory(root, files):
    """Remove only the inspected files, never a directory tree by name."""
    directories = {root}
    for path, identity in files.items():
        for parent in path.parents:
            regular(parent, directory=True)
            directories.add(parent)
            if parent == root:
                break
        if (os.readlink(path) if isinstance(identity, str) else regular(path)) != identity:
            return 'changed'
        path.unlink()
    for directory in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        directory.rmdir()
    return 'removed'


def remove_windows(state, exe, files, digest):
    # Running PE images cannot be removed in-process. The packaged uninstaller
    # has no path argument and will only act after our explicit go-ahead and exit.
    helper = exe.parent / 'deployment' / 'finish-retirement.ps1'
    if helper not in files or regular(helper) != files[helper]:
        return 'unconfirmed'
    # Use a system installation, never resolve the uninstaller's host via PATH.
    shell = Path(os.environ['ProgramFiles']) / 'PowerShell/7/pwsh.exe'
    if not shell.is_file():
        shell = Path(os.environ['SystemRoot']) / 'System32/WindowsPowerShell/v1.0/powershell.exe'
    if not native_autostart(state):
        return 'unconfirmed'
    child = subprocess.Popen([str(shell), '-NoProfile', '-NonInteractive', '-File', str(helper),
                              '-PanelPid', str(os.getpid()), '-PackageHash', digest],
                             cwd=exe.parents[2], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    ready = []
    reader = Thread(target=lambda: ready.append(child.stdout.readline(64).strip()), daemon=True)
    reader.start()
    try:
        reader.join(15)
        if ready != [b'ready']:
            return 'unregistered-helper-unavailable'
        child.stdin.write(b'unregistered\n')
        child.stdin.flush()
        return f'waiting-for-exit {exe.parent.name}.retirement-{os.getpid()}.json'
    finally:
        child.stdin.close()
        if not reader.is_alive():
            child.stdout.close()


def uninstall(state, installed):
    if not getattr(sys, 'frozen', False):
        return 'source'
    try:
        exe = Path(sys.executable).resolve(strict=True)
        files = package_inventory(state, exe, installed)
        if WINDOWS:
            from .windows_seed import install_lock
            with install_lock(exe.parents[2]):
                return remove_windows(state, exe, files, installed[1])
        if sys.platform == 'linux':
            return remove_linux(state, exe, files)
    except Exception as exc:
        print(f'Spearmint: 转为本机核对安装目录 ({type(exc).__name__})。', flush=True)
        return 'incomplete'
    return 'unconfirmed'


def deactivate(state, installed=(None, None)):
    from .grove_retirement import retired

    if state.retirement_history.exists() or not retired(state):
        return
    try:
        panel, app = finalize(state, lambda local: uninstall(local, installed))
    except Exception as exc:
        print(f'Spearmint: 已退役，未完成清理，请核查原状态目录 ({type(exc).__name__})。', flush=True)
        return
    print(f'Spearmint: 已退役。面板数据 {panel}，安装包 {app}。审计归档 {state.retirement_history}', flush=True)

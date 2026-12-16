"""Opt out of autostart only for the current native installation on orderly exit."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys

from .grove_retirement import retired
from .platforms import WINDOWS
from .state import audit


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
            matches.append(task)
    if len(matches) == 1:
        matches[0].Enabled = False
        return not matches[0].Enabled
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


def deactivate(state):
    if not retired(state):
        return
    try:
        disabled = native_autostart(state)
    except Exception:
        # A failed host check cannot undo the committed retirement.
        disabled = False
    result = 'disabled' if disabled else 'unconfirmed'
    with state.connect(write=True) as db:
        audit(db, 'spearmint', 'local', 'grove.retirement_autostart', result)
    print('Spearmint: 本机面板已退役。' + ('已关闭面板自启。' if disabled else '未核实面板自启项。'), flush=True)

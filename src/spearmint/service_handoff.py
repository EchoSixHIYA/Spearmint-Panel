"""Hand an existing, stopped program to the host's unprivileged service manager."""
from contextlib import contextmanager
import json
from pathlib import Path
import re
import subprocess
import sys
import threading
import time
from xml.etree import ElementTree as ET

from .deployment_location import workload_dir
from .onboarding import write_private
from .platforms import WINDOWS
from .service_command import ensure_command_script
from .state import StateError


def kind(service):
    if service.driver == 'docker' or service.existing_system_service:
        return 'independent'
    if service.managed and service.driver == 'process' and service.spec.get('argv'):
        return 'scheduled-task' if WINDOWS else 'systemd-user' if sys.platform == 'linux' else None


def unit(argv, cwd):
    def quote(value):
        return '"' + value.replace('\\', '\\\\').replace('"', '\\"').replace('%', '%%') + '"'
    return ('[Unit]\nDescription=Independent application\n[Service]\nType=exec\n'
            'WorkingDirectory=' + cwd.replace('%', '%%') + '\nExecStart=:' +
            ' '.join(map(quote, argv)) + '\n[Install]\nWantedBy=default.target\n').encode()


def task_xml(argv, cwd, user, automatic):
    root = ET.Element('Task', version='1.2', xmlns='http://schemas.microsoft.com/windows/2004/02/mit/task')
    if automatic:
        trigger = ET.SubElement(ET.SubElement(root, 'Triggers'), 'LogonTrigger')
        ET.SubElement(trigger, 'UserId').text = user
    principal = ET.SubElement(ET.SubElement(root, 'Principals'), 'Principal', id='Owner')
    ET.SubElement(principal, 'UserId').text = user
    ET.SubElement(principal, 'LogonType').text = 'InteractiveToken'
    ET.SubElement(principal, 'RunLevel').text = 'LeastPrivilege'
    settings = ET.SubElement(root, 'Settings')
    for key, val in [('DisallowStartIfOnBatteries', 'false'), ('StopIfGoingOnBatteries', 'false'),
                     ('ExecutionTimeLimit', 'PT0S')]:
        ET.SubElement(settings, key).text = val
    action = ET.SubElement(ET.SubElement(root, 'Actions', Context='Owner'), 'Exec')
    ET.SubElement(action, 'Command').text = argv[0]
    ET.SubElement(action, 'Arguments').text = subprocess.list2cmdline(argv[1:])
    ET.SubElement(action, 'WorkingDirectory').text = cwd
    return ET.tostring(root, encoding='utf-16', xml_declaration=True)


def command(*args):
    return subprocess.run(args, check=True, capture_output=True, stdin=subprocess.DEVNULL, timeout=8).stdout


@contextmanager
def scheduler_folder():
    import pythoncom
    import win32com.client
    worker = threading.current_thread() is not threading.main_thread()
    if worker:
        pythoncom.CoInitializeEx(pythoncom.COINIT_APARTMENTTHREADED)
    try:
        scheduler = win32com.client.Dispatch('Schedule.Service')
        scheduler.Connect()
        yield scheduler
    except pythoncom.com_error as exc:
        code = (exc.excepinfo and exc.excepinfo[-1]) or exc.hresult
        raise OSError(f'Task Scheduler HRESULT 0x{code & 0xffffffff:08X}') from exc
    finally:
        if worker:
            pythoncom.CoUninitialize()


def register(name, file):
    if WINDOWS:
        with scheduler_folder() as scheduler:
            # Use the connected account. The XML principal already names its SID.
            # TASK_CREATE, TASK_LOGON_INTERACTIVE_TOKEN. Never overwrite an existing task.
            task = scheduler.NewTask(0)
            task.XmlText = file.read_text(encoding='utf-16')
            scheduler.GetFolder('\\').RegisterTaskDefinition(name, task, 2, None, None, 3, None)
    else:
        existing = subprocess.run(['systemctl', '--user', 'show', name, '--property=LoadState', '--value'],
                                  capture_output=True, stdin=subprocess.DEVNULL, timeout=8)
        if existing.returncode not in (0, 4) or existing.stdout.strip() != b'not-found':
            raise StateError('已有同名系统服务，交接已取消。')
        command('systemctl', '--user', 'link', str(file))


def start(name, automatic):
    if WINDOWS:
        with scheduler_folder() as scheduler:
            scheduler.GetFolder('\\').GetTask(name).Run('')
    else:
        if automatic:
            command('systemctl', '--user', 'enable', name)
        command('systemctl', '--user', 'start', name)


def running(name):
    if WINDOWS:
        with scheduler_folder() as scheduler:
            return scheduler.GetFolder('\\').GetTask(name).State == 4
    return command('systemctl', '--user', 'show', name, '-p', 'ActiveState', '--value').strip() == b'active'


def rollback(name):
    if WINDOWS:
        with scheduler_folder() as scheduler:
            folder = scheduler.GetFolder('\\')
            task = folder.GetTask(name)
            if task.State == 4:
                task.Stop(0)
            folder.DeleteTask(name, 0)
    else:
        command('systemctl', '--user', 'disable', '--now', name)


@contextmanager
def handoff(state, service):
    """No host command or destination is accepted from the API caller."""
    if kind(service) not in ('scheduled-task', 'systemd-user') or not re.fullmatch('[a-f0-9]{32}', service.id):
        raise StateError('该服务无法转换为独立服务。')
    spec = service.spec
    argv, cwd = spec['argv'], spec['cwd']
    if (not Path(cwd).is_absolute() or not Path(cwd).is_dir() or not Path(argv[0]).is_absolute()
            or any(not s.isprintable() and s for s in [cwd, *argv])):
        raise StateError('请检查原程序的工作目录和启动命令。')
    name = 'Standalone-' + service.id + ('' if WINDOWS else '.service')
    file = workload_dir(state, 'handoffs') / (name + '.xml' if WINDOWS else name)
    settings = file.with_suffix('.json')
    if any(path.exists() or path.is_symlink() for path in (file, settings)):
        raise StateError('已有同名交接文件，请核对该程序是否已由系统接管。')
    automatic = spec.get('autostart') is True
    try:
        ensure_command_script(state, spec)
        if WINDOWS:
            import win32security
            from .platforms import current_sid
            user = win32security.ConvertSidToStringSid(current_sid())
            contents = task_xml(argv, cwd, user, automatic)
        else:
            contents = unit(argv, cwd)
        write_private(file, contents)
        linked = False
        saved = False
        try:
            # The catalog entry will disappear on successful handoff. Preserve the
            # original service settings alongside the host descriptor, privately.
            snapshot = dict(id=service.id, name=service.name, version=service.version,
                            driver=service.driver, target=service.target, spec=spec)
            write_private(settings, json.dumps(snapshot, ensure_ascii=False).encode())
            saved = True
            register(name, file)
            linked = True
            start(name, automatic)
            for _ in range(2):
                time.sleep(1)
                if not running(name):
                    raise StateError('独立服务启动未通过检查，保留原登记。')
            yield name
        except BaseException:
            if linked:
                try:
                    rollback(name)
                except (OSError, subprocess.SubprocessError) as exc:
                    raise StateError('交接回滚未完成，请先核对系统任务 ' + name) from exc
            file.unlink(missing_ok=True)
            if saved:
                settings.unlink(missing_ok=True)
            raise
    except (OSError, KeyError, subprocess.SubprocessError) as exc:
        if WINDOWS and '0x80070005' in str(exc):
            raise StateError('Windows 拒绝交接计划任务（0x80070005）。已保留原登记，请检查面板账号的计划任务权限。') from exc
        raise StateError('系统未能接管该程序，已保留原登记。请核对当前用户的服务管理权限。') from exc

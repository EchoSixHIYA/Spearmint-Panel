"""Hand an existing, stopped program to the host's unprivileged service manager."""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import subprocess
import sys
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


def register(name, file):
    if WINDOWS:
        command('schtasks.exe', '/Create', '/TN', name, '/XML', str(file))
    else:
        existing = subprocess.run(['systemctl', '--user', 'show', name, '--property=LoadState', '--value'],
                                  capture_output=True, stdin=subprocess.DEVNULL, timeout=8)
        if existing.returncode not in (0, 4) or existing.stdout.strip() != b'not-found':
            raise StateError('已有同名系统服务，交接已取消。')
        command('systemctl', '--user', 'link', str(file))


def start(name, automatic):
    if WINDOWS:
        command('schtasks.exe', '/Run', '/TN', name)
    else:
        if automatic:
            command('systemctl', '--user', 'enable', name)
        command('systemctl', '--user', 'start', name)


def running(name):
    if WINDOWS:
        # Task Scheduler state 4 is running regardless of the display language.
        return command('powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                       "(Get-ScheduledTask -TaskPath '\\' -TaskName '" + name + "').State.value__").strip() == b'4'
    return command('systemctl', '--user', 'is-active', name).strip() == b'active'


def rollback(name):
    if WINDOWS:
        try:
            command('schtasks.exe', '/End', '/TN', name)
        finally:
            command('schtasks.exe', '/Delete', '/TN', name, '/F')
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
    if file.exists() or file.is_symlink():
        raise StateError('已有同名交接文件，请核对该程序是否已由系统接管。')
    automatic = spec.get('autostart') is True
    try:
        ensure_command_script(state, spec)
        if WINDOWS:
            user = os.environ['USERDOMAIN'] + '\\' + os.environ['USERNAME']
            contents = task_xml(argv, cwd, user, automatic)
        else:
            contents = unit(argv, cwd)
        write_private(file, contents)
        linked = False
        try:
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
            raise
    except (OSError, KeyError, subprocess.SubprocessError) as exc:
        raise StateError('系统未能接管该程序，已保留原登记。请核对当前用户的服务管理权限。') from exc

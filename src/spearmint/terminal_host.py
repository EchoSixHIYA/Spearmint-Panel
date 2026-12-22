"""Native interactive terminals, isolated from the panel's own console."""
from contextlib import suppress
import os
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
from uuid import uuid4

import psutil

from .platforms import WINDOWS


def login_host_keys(directory=Path('/etc/ssh')):
    """Pin the loopback server to this host's public keys, never trust on first use."""
    keys = []
    for path in directory.glob('ssh_host_*_key.pub'):
        try:
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022
                    or info.st_size > 16384):
                continue
            kind, key, *_ = path.read_text('ascii').split()
            if kind in ('ssh-ed25519', 'ssh-rsa') or kind.startswith('ecdsa-sha2-'):
                keys.append(f'127.0.0.1 {kind} {key}\n')
        except (OSError, ValueError):
            continue
    return ''.join(keys)


def login_account():
    if sys.platform != 'linux' or not os.access('/usr/bin/ssh', os.X_OK):
        return None
    import pwd
    try:
        if os.geteuid() and login_host_keys():
            return pwd.getpwuid(os.geteuid()).pw_name
    except (KeyError, OSError):
        pass
    return None


def login_command(account, known_hosts):
    # Only allow an independently authenticated login to the local account.
    return ['/usr/bin/ssh', '-F', '/dev/null', '-tt', '-p', '22',
            '-o', 'StrictHostKeyChecking=yes', '-o', 'GlobalKnownHostsFile=/dev/null',
            '-o', 'UserKnownHostsFile="' + str(known_hosts) + '"', '-o', 'UpdateHostKeys=no',
            '-o', 'PreferredAuthentications=keyboard-interactive,password',
            '-o', 'PubkeyAuthentication=no', '-o', 'IdentityAgent=none', '-o', 'ForwardAgent=no',
            '-o', 'ClearAllForwardings=yes', '-o', 'EscapeChar=none', '-o', 'ConnectTimeout=6',
            '-l', account, '127.0.0.1']


def login_shell() -> int:
    import fcntl
    import termios

    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    if sys.argv[-2:-1] == ['--system-login']:
        account = login_account()
        if not account:
            return 1
        command = login_command(account, sys.argv[-1])
        os.execve(command[0], command, {'TERM': 'xterm-256color', 'PATH': '/usr/bin:/bin',
                                      'LANG': os.environ.get('LANG', 'C.UTF-8'), 'SSH_ASKPASS_REQUIRE': 'never'})
    shell = shutil.which('bash') or '/bin/sh'
    os.execve(shell, [shell, '-i'], {**os.environ, 'TERM': 'xterm-256color', 'COLORTERM': 'truecolor'})
    return 1


class UnixTerminal:
    def __init__(self, columns: int, rows: int, system_login=False):
        self.login_dir = None
        self.fd, slave = os.openpty()
        try:
            self.resize(columns, rows)
            launcher = [sys.executable, '--internal-terminal'] if getattr(sys, 'frozen', False) else [sys.executable, '-m', __name__]
            if system_login:
                self.login_dir = tempfile.TemporaryDirectory(prefix='spearmint-login-')
                known_hosts = Path(self.login_dir.name, 'known_hosts')
                known_hosts.write_text(login_host_keys(), encoding='ascii')
                launcher.extend(['--system-login', str(known_hosts)])
            self.process = subprocess.Popen(launcher, stdin=slave, stdout=slave, stderr=slave,
                                            start_new_session=True, cwd=Path.home(), close_fds=True)
        except BaseException:
            os.close(self.fd)
            if self.login_dir:
                self.login_dir.cleanup()
            raise
        finally:
            os.close(slave)

    def read(self) -> bytes:
        return os.read(self.fd, 32768)

    def write(self, data: bytes) -> None:
        while data:
            size = os.write(self.fd, data)
            data = data[size:]

    def resize(self, columns: int, rows: int) -> None:
        import fcntl
        import termios
        fcntl.ioctl(self.fd, termios.TIOCSWINSZ, struct.pack('HHHH', rows, columns, 0, 0))

    def close(self) -> None:
        children = []
        with suppress(psutil.Error):
            children = psutil.Process(self.process.pid).children(recursive=True)
        for child in reversed(children):
            with suppress(psutil.Error):
                child.terminate()
        with suppress(ProcessLookupError):
            os.killpg(self.process.pid, signal.SIGTERM)
        _, pending = psutil.wait_procs(children, timeout=.5)
        for child in pending:
            with suppress(psutil.Error):
                child.kill()
        with suppress(ProcessLookupError):
            os.killpg(self.process.pid, signal.SIGKILL)
        with suppress(subprocess.TimeoutExpired):
            self.process.wait(timeout=2)
        os.close(self.fd)
        if self.login_dir:
            self.login_dir.cleanup()


class WindowsTerminal:
    def __init__(self, columns: int, rows: int):
        import win32api
        import win32con
        import win32job
        from winpty import Backend, PtyProcess

        shell = str(Path(os.environ.get('SystemRoot', r'C:\Windows')) / 'System32/cmd.exe')
        self.process = PtyProcess.spawn([shell, '/d', '/q'], cwd=str(Path.home()), dimensions=(rows, columns), backend=Backend.ConPTY)
        try:
            self.job = win32job.CreateJobObject(None, 'Spearmint-Terminal-' + uuid4().hex)
            limits = win32job.QueryInformationJobObject(self.job, win32job.JobObjectExtendedLimitInformation)
            limits['BasicLimitInformation']['LimitFlags'] = win32job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            win32job.SetInformationJobObject(self.job, win32job.JobObjectExtendedLimitInformation, limits)
            handle = win32api.OpenProcess(win32con.PROCESS_SET_QUOTA | win32con.PROCESS_TERMINATE, False, self.process.pid)
            try:
                win32job.AssignProcessToJobObject(self.job, handle)
            finally:
                handle.Close()
        except BaseException:
            self.process.close(force=True)
            if hasattr(self, 'job'):
                self.job.Close()
            raise

    def read(self) -> bytes:
        return self.process.read(32768).encode('utf-8')

    def write(self, data: bytes) -> None:
        self.process.write(data.decode('utf-8'))

    def resize(self, columns: int, rows: int) -> None:
        self.process.setwinsize(rows, columns)

    def close(self) -> None:
        import win32job
        try:
            win32job.TerminateJobObject(self.job, 0)
            self.process.close(force=True)
        finally:
            self.job.Close()


def open_terminal(columns: int, rows: int, system_login=False):
    if system_login and not login_account():
        raise OSError('System login unavailable')
    return WindowsTerminal(columns, rows) if WINDOWS else UnixTerminal(columns, rows, system_login)


if __name__ == '__main__':
    raise SystemExit(login_shell())

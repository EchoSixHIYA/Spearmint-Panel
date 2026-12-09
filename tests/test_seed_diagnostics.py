from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from subprocess import CalledProcessError
from tempfile import TemporaryDirectory
from threading import RLock
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, MagicMock, Mock, patch

from pydantic import ValidationError

from spearmint import grove_authorization, seed_ssh, seed_transport, seed_wizard
from spearmint.peer.protocol import PeerError
from spearmint.state import State


class SeedDiagnosticsTest(unittest.TestCase):
    def test_empty_ssh_password_still_requires_host_verification_and_server_authorization(self):
        fields = dict(host='192.0.2.1', port=22, username='fixture-user', secret='')
        credentials = seed_wizard.SSHInput.model_validate(fields)
        with self.assertRaises(ValidationError):
            seed_wizard.SSHInput.model_validate(dict(fields, key=True))

        connection = object.__new__(seed_ssh.Connection)
        connection.fingerprint = 'fixture-fingerprint'
        connection.transport = MagicMock()
        with self.assertRaises(PeerError) as mismatch:
            connection.login('different-fingerprint', credentials.username, credentials.secret, credentials.key)
        self.assertEqual(mismatch.exception.code, 'SEED_HOST_KEY')
        connection.transport.auth_password.assert_not_called()

        connection.transport.is_authenticated.return_value = False
        with self.assertRaises(PeerError) as rejected:
            connection.login(connection.fingerprint, credentials.username, credentials.secret, credentials.key)
        self.assertEqual(rejected.exception.code, 'SEED_SSH_AUTH')
        connection.transport.auth_password.assert_called_once_with('fixture-user', '', fallback=False)
        connection.transport.auth_none.assert_not_called()

    def test_linux_runtime_baseline_is_checked_before_installation(self):
        from scripts.linux_compatibility import LINUX_GLIBC_BASELINE
        self.assertEqual(seed_ssh.MINIMUM_GLIBC, LINUX_GLIBC_BASELINE)
        for libc in ('glibc 2.17', 'glibc 2.31', 'glibc 2.39'):
            connection = object.__new__(seed_ssh.Connection)
            connection.answer = lambda *args: ('SPMT_OS=Linux\nSPMT_ARCH=x86_64\nSPMT_UID=1000\nSPMT_HOME=/home/test\nSPMT_LIBC=' + libc).encode()
            self.assertEqual(connection.system(), ('linux-amd64', '/home/test'))
        for libc in ('glibc 2.16', 'musl libc (x86_64)'):
            connection = object.__new__(seed_ssh.Connection)
            connection.answer = lambda *args: ('SPMT_OS=Linux\nSPMT_ARCH=x86_64\nSPMT_UID=1000\nSPMT_HOME=/home/test\nSPMT_LIBC=' + libc).encode()
            with self.assertRaises(seed_ssh.SystemSeedFailure) as caught:
                connection.system()
            self.assertEqual(caught.exception.code, 'SEED_SYSTEM_LIBC')

    def test_ssh_preserves_stdout_and_bounded_stderr_separately(self):
        channel = MagicMock()
        channel.__enter__.return_value = channel
        channel.recv_ready.side_effect = [True, False, False]
        channel.recv.return_value = b'SPEARMINT_SEED_CHECKPOINT=archive\n'
        channel.recv_stderr_ready.side_effect = [True, False]
        channel.recv_stderr.return_value = b'x' * 12000 + b'GLIBC_2.38 not found'
        channel.exit_status_ready.return_value = True
        channel.recv_exit_status.return_value = 42
        connection = object.__new__(seed_ssh.Connection)
        connection.transport = SimpleNamespace(open_session=lambda **_: channel)
        output = BytesIO()
        with self.assertRaises(CalledProcessError) as caught:
            connection.run('seed', BytesIO(b'archive'), output, 2)
        self.assertEqual(caught.exception.returncode, 42)
        self.assertEqual(len(caught.exception.stderr), 8192)
        self.assertTrue(caught.exception.stderr.endswith(b'GLIBC_2.38 not found'))
        self.assertEqual(output.getvalue(), b'SPEARMINT_SEED_CHECKPOINT=archive\n')

    def test_diagnostic_redacts_credentials_and_limits_output(self):
        error = CalledProcessError(42, 'command containing a secret', stderr=(
            b'GLIBC_2.38 not found\n'
            b'https://host/setup#secret\npassword=short-secret\n'
            b'{"token": "short-token"}\n' + b'A' * 2000))
        phase, code, detail = seed_transport.diagnostic(error)
        self.assertEqual((phase, code), ('verify', 42))
        self.assertIn('GLIBC_2.38', detail)
        self.assertNotIn('short-secret', detail)
        self.assertNotIn('short-token', detail)
        self.assertNotIn('https://host', detail)
        self.assertNotIn('command containing', detail)
        self.assertNotIn('A' * 64, detail)
        self.assertLessEqual(len(detail), 2048)

    def test_uncertain_install_keeps_checkpoint_exit_and_stderr(self):
        task = Path(__file__).resolve().parents[1] / 'work/tmp/seed-diagnostics-tests'
        task.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=task) as directory:
            work = Path(directory)
            archive = work / 'package.tar.gz'
            archive.write_bytes(b'fixture archive')

            def runner(command, source, output, timeout):
                output.write(b'SPEARMINT_SEED_CHECKPOINT=installer\n')
                raise CalledProcessError(43, command, stderr=b'The installed panel failed its health check')

            with self.assertRaises(seed_transport.UnconfirmedInstall) as caught:
                seed_transport.install(archive, work, host='192.0.2.1', target='linux-arm64',
                                       digest=sha256(archive.read_bytes()).hexdigest(), invitation_data=b'{}',
                                       origin='https://192.0.2.1:8765', port=8765, windows={}, quiet=True,
                                       runner=runner)
            phase, code, detail = seed_transport.diagnostic(caught.exception)
            self.assertEqual((phase, code), ('install', 43))
            self.assertIn('checkpoint=installer', detail)
            self.assertIn('failed its health check', detail)

    def test_wizard_returns_linux_failure_details(self):
        wizard = object.__new__(seed_wizard.SeedWizard)
        wizard.lock = RLock()
        wizard.workers = ThreadPoolExecutor(max_workers=1)
        temporary = Path.cwd() / 'work/tmp/seed-diagnostics-tests'
        temporary.mkdir(parents=True, exist_ok=True)
        fixture = TemporaryDirectory(dir=temporary)
        self.addCleanup(fixture.cleanup)
        wizard.state = State(Path(fixture.name) / 'state')
        wizard.state.initialize(lambda: 'fixture')
        authorization = grove_authorization.issue(wizard.state.signing_key(), {'identity': ['realm', 'actor', 1, 0, 0]}, [])
        job = seed_wizard.Job(('source', 'actor'), authorization, '192.0.2.1', 22, status='installing')

        def fail(job):
            raise CalledProcessError(42, 'seed', stderr=b'libm.so.6: GLIBC_2.38 not found')

        wizard.schedule(job, fail)
        wizard.workers.shutdown(wait=True)
        view = job.view()
        self.assertEqual(view['error'], 'SEED_INSTALL')
        self.assertEqual(view['status'], 'failed')
        self.assertEqual(view['failure_phase'], 'verify')
        self.assertEqual(view['failure_exit'], 42)
        self.assertIn('GLIBC_2.38', view['failure_detail'])
        with wizard.state.connect(read_only=True) as db:
            receipt = db.execute("SELECT target,reason FROM audit WHERE event='seed.wizard.failed'").fetchone()
        self.assertEqual(receipt['target'], '192.0.2.1')
        self.assertIn('GLIBC_2.38', receipt['reason'])

    def test_linux_identification_ignores_login_banner_and_preserves_home_spaces(self):
        connection = object.__new__(seed_ssh.Connection)
        connection.answer = lambda *_: b'Welcome to Ubuntu\nSPMT_OS=Linux\nSPMT_ARCH=x86_64\nSPMT_HOME=/home/app user\nSPMT_UID=1000\n'
        self.assertEqual(connection.system(), ('linux-amd64', '/home/app user'))

    def test_linux_arm64_and_root_have_specific_results(self):
        connection = object.__new__(seed_ssh.Connection)
        connection.answer = lambda *_: b'SPMT_OS=Linux\nSPMT_ARCH=aarch64\nSPMT_HOME=/home/app\nSPMT_UID=1000\n'
        self.assertEqual(connection.system(), ('linux-arm64', '/home/app'))
        connection.answer = lambda *_: b'SPMT_OS=Linux\nSPMT_ARCH=x86_64\nSPMT_HOME=/root\nSPMT_UID=0\n'
        self.assertEqual(connection.system(), ('linux-amd64', '/opt'))
        self.assertTrue(connection.linux_root)

    def test_root_connection_prepares_non_root_execution_identity(self):
        connection = object.__new__(seed_ssh.Connection)
        connection.linux_root = True
        connection.root_answer = lambda *_: b'SPMT_RUNNER_UID=991\n'
        connection.prepare_linux('/opt/Spearmint/programs', 'fixture-grove')
        self.assertEqual(connection.linux_uid, 991)
        self.assertTrue(connection.linux_user.startswith('spmt-'))
        self.assertTrue(connection.linux_home.startswith('/var/lib/spearmint-runtimes/'))


class SeedMembershipStatusTest(unittest.IsolatedAsyncioTestCase):
    async def test_accepted_enrollment_waits_and_confirms_after_transient_mesh_failure(self):
        node = 'spm1-' + 'a' * 64
        job_id = 'b' * 32
        job = seed_wizard.Job(('source', 'session'), {}, '192.0.2.1', 22, status='admitting', node=node,
                              connection=Mock(), voting_requested=True)
        connection = job.connection
        wizard = object.__new__(seed_wizard.SeedWizard)
        wizard.lock = RLock()
        wizard.jobs = {job_id: job}
        wizard.audit = Mock()

        async def work(function, *args):
            return function(*args)

        wizard.remote = SimpleNamespace(work=work,
            peer_deployment=AsyncMock(side_effect=[PeerError('OFFLINE', 'Waiting for a connection'), {'node_id': node}]),
            voter_service=SimpleNamespace(enqueue=Mock(return_value=job_id)))

        with patch.object(seed_wizard, 'monotonic', side_effect=[0, 106, 106]):
            self.assertFalse(wizard.wait_for_membership(job, Mock()))
        self.assertEqual(job.view()['status'], 'awaiting-membership')
        self.assertEqual(job.expire, 1006)
        self.assertIsNone(job.view()['error'])
        connection.close.assert_called_once()
        wizard.audit.assert_not_called()

        await wizard.reconcile_memberships()
        self.assertEqual(job.view()['status'], 'awaiting-membership')
        await wizard.reconcile_memberships()
        await wizard.reconcile_memberships()
        self.assertEqual(job.view()['status'], 'joined')
        self.assertEqual(job.view()['voter_status'], 'pending')
        wizard.audit.assert_called_once_with(job, job_id, 'joined')
        wizard.remote.voter_service.enqueue.assert_called_once_with(node, True, job.identity, job_id)


if __name__ == '__main__':
    unittest.main()

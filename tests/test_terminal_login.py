import unittest
from unittest.mock import MagicMock, patch

from spearmint import terminal_host as host
from spearmint.terminal_service import PeerError, TerminalService, TerminalSession, wire_b64


class TerminalLoginTest(unittest.TestCase):
    def test_system_login_requires_local_account_and_pins_host(self):
        args = host.login_command('operator', '/tmp/fixture/known_hosts')
        self.assertEqual(args[-3:], ['-l', 'operator', '127.0.0.1'])
        for option in ('StrictHostKeyChecking=yes', 'ClearAllForwardings=yes', 'IdentityAgent=none',
                       'UserKnownHostsFile="/tmp/fixture/known_hosts"', 'PubkeyAuthentication=no'):
            self.assertIn(option, args)
        with patch.object(host, 'login_account', return_value=None):
            with self.assertRaises(OSError):
                host.open_terminal(80, 24, True)

    def test_mode_and_authority_are_bound_to_session(self):
        service = TerminalService(MagicMock(), 'test')
        actor = MagicMock(identity=('session', 'account'))
        identifier = 'a' * 32
        def start(**fields):
            return service.request(actor, 'source', 'b' * 32, identifier, 'open', dict(columns=80, rows=24, **fields))
        with patch('spearmint.terminal_service.login_account', return_value=None), self.assertRaises(PeerError):
            start(system_login=True)
        backend = MagicMock()
        backend.read.return_value = b''
        with patch('spearmint.terminal_service.login_account', return_value='operator'), \
             patch('spearmint.terminal_service.open_terminal', return_value=backend) as opened, \
             patch('spearmint.terminal_service.audit') as audit:
            with self.assertRaises(PeerError):
                start(system_login='yes')
            with self.assertRaises(PeerError):
                start(system_login=True, user='other')
            self.assertEqual(start(system_login=True)['login_account'], 'operator')
            self.assertEqual(start(system_login=True)['session'], identifier)
            opened.assert_called_once_with(80, 24, True)
            self.assertEqual(audit.call_args.args[-2], 'terminal.system_login')
            with self.assertRaises(PeerError):
                start()
            actor.require.side_effect = PeerError('DENIED', 'revoked')
            with self.assertRaises(PeerError):
                start(system_login=True)
            service.sessions[identifier].close()
            backend.close.assert_called_once()

    def test_retried_paste_writes_once_without_retaining_plaintext(self):
        backend = MagicMock()
        session = TerminalSession(('source', 'id', 'user'), backend, MagicMock())
        session.buffer.extend(b'prompt')
        chunk = ('🌿' * 1024).encode()
        request = dict(sequence=1, offset=0, data=wire_b64(chunk), columns=80, rows=24)
        self.assertEqual(session.exchange(request), session.exchange(request))
        backend.write.assert_called_once_with(chunk)
        self.assertNotIn(chunk, vars(session).values())
        with self.assertRaises(PeerError):
            session.exchange(dict(request, data=wire_b64(b'changed')))
        with self.assertRaises(ValueError):
            session.exchange(dict(request, sequence=2, data=wire_b64(chunk + b'x')))

import os
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch


@unittest.skipUnless(os.name == 'nt', 'Windows Proactor')
class WindowsCloseTest(unittest.TestCase):
    def test_tls_uses_panel_transport(self):
        from spearmint import windows_asyncio as win
        loop = win.loop_factory()
        self.addCleanup(loop.close)
        with patch.object(win.sslproto, 'SSLProtocol') as factory, patch.object(win, '_PanelSocketTransport') as sock:
            raw, app, context, server = object(), object(), object(), object()
            transport = loop._make_ssl_transport(raw, app, context, server_side=True, server=server)
            self.assertIs(transport, factory.return_value._app_transport)
            sock.assert_called_once_with(loop, raw, factory.return_value, None, None, server)

    def test_teardown_only_and_detach_once(self):
        from spearmint import windows_asyncio as win
        close = win._PanelSocketTransport._call_connection_lost
        loop = win.loop_factory()
        self.addCleanup(loop.close)
        def transport(error):
            sock, server = Mock(), Mock()
            sock.shutdown.side_effect = error
            return SimpleNamespace(_sock=sock, _server=server, _protocol=Mock(), _loop=loop,
                                   _called_connection_lost=False), sock, server
        with self.assertLogs(win.__name__, level='DEBUG') as records:
            for _ in range(40):
                t, sock, server = transport(ConnectionResetError(10054, 'reset'))
                close(t, None)
                close(t, None)
                server._detach.assert_called_once_with()
                sock.close.assert_called_once_with()
                t._protocol.connection_lost.assert_called_once_with(None)
        self.assertEqual(len(records.output), 1)
        t, sock, server = transport(PermissionError(5, 'denied'))
        with self.assertRaises(PermissionError):
            close(t, None)
        sock.close.assert_called_once_with()
        server._detach.assert_called_once_with()
        t, _, _ = transport(ConnectionResetError(10054, 'reset'))
        t._protocol.connection_lost.side_effect = RuntimeError('handler')
        with self.assertRaisesRegex(RuntimeError, 'handler'):
            close(t, None)

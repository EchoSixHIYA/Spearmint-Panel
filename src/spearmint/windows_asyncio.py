"""Complete Windows socket teardown when the peer has already reset the connection."""
from asyncio import ProactorEventLoop, sslproto
from asyncio.proactor_events import _ProactorSocketTransport
from errno import WSAECONNRESET
import logging
from socket import SHUT_RDWR
from time import monotonic


class _PanelSocketTransport(_ProactorSocketTransport):
    def _call_connection_lost(self, exc):
        if self._called_connection_lost:
            return
        try:
            self._protocol.connection_lost(exc)
        finally:
            sock, server = self._sock, self._server
            try:
                if sock.fileno() != -1:
                    sock.shutdown(SHUT_RDWR)
            except ConnectionResetError as error:
                if getattr(error, 'winerror', None) != WSAECONNRESET and error.errno != WSAECONNRESET:
                    raise
                self._loop.record_peer_reset()
            finally:
                try:
                    sock.close()
                finally:
                    self._sock = self._server = None
                    self._called_connection_lost = True
                    if server is not None:
                        server._detach()


class _PanelProactorEventLoop(ProactorEventLoop):
    def record_peer_reset(self):
        self._reset_count = getattr(self, '_reset_count', 0) + 1
        now = monotonic()
        if now >= getattr(self, '_next_reset_log', 0):
            logging.getLogger(__name__).debug('Peer resets during Windows socket close: %d', self._reset_count)
            self._reset_count = 0
            self._next_reset_log = now + 60

    def _make_socket_transport(self, sock, protocol, waiter=None, extra=None, server=None):
        return _PanelSocketTransport(self, sock, protocol, waiter, extra, server)

    def _make_ssl_transport(self, rawsock, protocol, sslcontext, waiter=None, *, server_side=False,
                            server_hostname=None, extra=None, server=None,
                            ssl_handshake_timeout=None, ssl_shutdown_timeout=None):
        # Proactor creates the socket directly on its TLS path, bypassing
        # _make_socket_transport. Keep protocol errors visible in both paths.
        tls = sslproto.SSLProtocol(self, protocol, sslcontext, waiter, server_side, server_hostname,
                                   ssl_handshake_timeout=ssl_handshake_timeout,
                                   ssl_shutdown_timeout=ssl_shutdown_timeout)
        self._make_socket_transport(rawsock, tls, extra=extra, server=server)
        return tls._app_transport


def loop_factory() -> ProactorEventLoop:
    return _PanelProactorEventLoop()

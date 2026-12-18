"""Live web listener owned by the serving process, independent of the signed Grove origin."""
import asyncio
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
import ssl
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .onboarding import write_private
from .peer.protocol import PeerError
from .state import StateError, private_path


def panel_ip(value):
    if value == 'localhost':
        return value
    address = ip_address(value)
    if ('%' in value or address.is_multicast or address.is_link_local or
            address.is_reserved and not address.is_loopback or
            getattr(address, "ipv4_mapped", None) is not None):
        raise ValueError('Use a local interface address or loopback')
    return str(address)


def loopback(bind):
    return bind == 'localhost' or ip_address(bind).is_loopback


@dataclass(frozen=True)
class Endpoint:
    bind_ip: str
    port: int
    https: bool

    def __post_init__(self):
        if (type(self.port) is not int or not 1024 <= self.port <= 65535
                or type(self.https) is not bool or not isinstance(self.bind_ip, str)
                or panel_ip(self.bind_ip) != self.bind_ip or not self.https and not loopback(self.bind_ip)):
            raise ValueError('Invalid panel endpoint')


class PanelListener:
    def __init__(self, state, origin, bind, port, native):
        self.path = state.directory / 'panel-listener.json'
        self.origin = origin
        self.base = Endpoint(bind, port, native)
        self.current = self.base
        self.server = self.loop = None
        self._load()

    def _load(self):
        try:
            private_path(self.path, 0o600)
        except FileNotFoundError:
            return
        try:
            data = json.loads(self.path.read_bytes())
            # An explicit change to the launch configuration takes precedence.
            if data['origin'] == self.origin and data['base'] == asdict(self.base):
                self.current = Endpoint(**data['endpoint'])
                if self.base.https and not self.current.https:
                    raise ValueError('Cannot disable native TLS')
        except (TypeError, ValueError, KeyError) as error:
            raise StateError('Invalid saved panel listener') from error

    def attach(self, server):
        self.server = server
        self.loop = asyncio.get_running_loop()
        self._switch = asyncio.Lock()

    def info(self):
        return {**asdict(self.current), 'origin': self.origin, 'native': self.base.https,
                'listening': bool(self.server and any(s.is_serving() for s in self.server.servers))}

    def direct_origin(self, host, local):
        endpoint = self.current
        if not endpoint.https or not local or local[1] != endpoint.port:
            return None
        allowed = {local[0], urlsplit(self.origin).hostname}
        if loopback(local[0]):
            allowed.add('localhost')
        for address in allowed:
            authority = f'[{address}]' if ':' in address else address
            if host == f'{authority}:{endpoint.port}':
                return 'https://' + host
        return None

    def tls_files(self, endpoint):
        """Only generate a certificate when the original service has no TLS files."""
        cert = self.path.with_name('panel-local.crt')
        key = self.path.with_name('panel-local.key')
        if not endpoint.https or self.base.https:
            return None, None
        names = {'localhost', '127.0.0.1', '::1', urlsplit(self.origin).hostname}
        if endpoint.bind_ip != '0.0.0.0':
            names.add(endpoint.bind_ip)
        alternatives = []
        for name in sorted(names):
            try:
                alternatives.append(x509.IPAddress(ip_address(name)))
            except ValueError:
                alternatives.append(x509.DNSName(name))
        now = datetime.now(timezone.utc)
        if key.exists():
            private_path(key, 0o600)
            secret = serialization.load_pem_private_key(key.read_bytes(), password=None)
        else:
            secret = ec.generate_private_key(ec.SECP256R1())
            write_private(key, secret.private_bytes(serialization.Encoding.PEM,
                          serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        if cert.exists():
            private_path(cert, 0o600)
            current = x509.load_pem_x509_certificate(cert.read_bytes())
            if (current.not_valid_after_utc > now + timedelta(days=7)
                    and current.public_key() == secret.public_key()
                    and current.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    == x509.SubjectAlternativeName(alternatives)):
                return cert, key
        subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'Spearmint panel')])
        leaf = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
                .public_key(secret.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=365))
                .add_extension(x509.SubjectAlternativeName(alternatives), critical=False)
                .sign(secret, hashes.SHA256()))
        write_private(cert, leaf.public_bytes(serialization.Encoding.PEM))
        return cert, key

    def change(self, expected, endpoint):
        # Workspace RPCs and seed admission execute in worker threads.
        if not self.loop or not self.loop.is_running() or self.server.should_exit:
            raise PeerError('BUSY', '网页面板尚未启动完成。')
        return asyncio.run_coroutine_threadsafe(self._change(expected, endpoint), self.loop).result()

    async def _change(self, expected, endpoint):
        async with self._switch:
            previous = self.current
            if expected != previous:
                raise PeerError('CONFLICT', '面板监听配置已变更，请刷新后再试。')
            if endpoint == previous:
                return self.info()
            if self.base.https and not endpoint.https:
                raise PeerError('DENIED', '请保留安装时配置的 HTTPS 证书。')
            config = self.server.config

            def factory():
                return config.http_protocol_class(config=config, server_state=self.server.server_state,
                                                  app_state=self.server.lifespan.state, _loop=self.loop)

            async def open_server(value, context):
                return await self.loop.create_server(factory, host=value.bind_ip, port=value.port,
                                                     ssl=context, backlog=config.backlog)

            def prepare_tls():
                if self.base.https:
                    return config.ssl
                if endpoint.https:
                    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                    context.load_cert_chain(*self.tls_files(endpoint))
                    return context
                return None

            old = self.server.servers
            old_context = config.ssl
            overlap = (endpoint.port == previous.port and
                       (previous.bind_ip == endpoint.bind_ip or
                        {'0.0.0.0', 'localhost'} & {previous.bind_ip, endpoint.bind_ip}))
            replacement = None
            stopped = False
            try:
                context = await asyncio.to_thread(prepare_tls)
                if overlap:
                    # The OS cannot reserve the same socket twice. Keep accepted connections alive.
                    for listener in old:
                        listener.close()
                    stopped = True
                replacement = await open_server(endpoint, context)
                record = {'origin': self.origin, 'base': asdict(self.base), 'endpoint': asdict(endpoint)}
                await asyncio.to_thread(write_private, self.path, json.dumps(record).encode())
            except (OSError, ValueError, StateError) as error:
                if replacement:
                    replacement.close()
                if stopped:
                    self.server.servers = [await open_server(previous, old_context)]
                raise PeerError('PANEL_LISTENER_UNAVAILABLE', '无法切换网页监听，请检查本机地址、端口和证书。') from error
            self.current = endpoint
            config.host, config.port, config.ssl = endpoint.bind_ip, endpoint.port, context
            self.server.servers = [replacement]
            for listener in old:
                listener.close()
            return self.info()

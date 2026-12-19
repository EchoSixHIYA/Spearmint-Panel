"""A graft uses its own pinned TLS session. Never add its key to Mesh trust."""
import asyncio
import json
import logging
import socket
from contextlib import suppress
from datetime import datetime, timezone
from hashlib import sha256
from ipaddress import ip_address
from time import time

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID

from .. import grove
from .credentials import node_id, tls_context
from .protocol import DEADLINE, RANDOM_ID, PeerError, parse_b64, wire_b64
from .session import Session

METHOD = 'grove.graft.v1'
DOMAIN = 'graft-bridge'
MAGIC = b'G'
TTL = 600
logger = logging.getLogger(__name__)


def public_host(host):
    try:
        ip = ip_address(host or '')
        if ip.is_global and not ip.is_multicast and not ip.is_reserved and '%' not in str(ip):
            return str(ip)
    except ValueError:
        pass
    return None


def certificate(key, link):
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, link)])
    return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(int(link, 16) + 1)
            .not_valid_before(datetime(2025, 1, 1, tzinfo=timezone.utc))
            .not_valid_after(datetime(2125, 1, 1, tzinfo=timezone.utc))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName('graft.invalid')]), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, None))


def pem(der):
    return x509.load_der_x509_certificate(parse_b64(der, 1024)).public_bytes(serialization.Encoding.PEM)


def issue(key, link, realm, name, host, port, reply_to=''):
    claim = {'management': 2, 'link': link, 'realm': realm, 'name': name, 'node': node_id(key.public_key()),
             'host': public_host(host), 'port': port, 'reply_to': reply_to, 'issued': int(time())}
    cert = certificate(key, link).public_bytes(serialization.Encoding.DER)
    return 'SPG2.' + wire_b64(grove.encoded({'cert': wire_b64(cert), 'proof': grove.signed(DOMAIN, claim, key)}))


def inspect_code(code, *, fresh=True):
    try:
        if not isinstance(code, str) or not code.startswith(('SPG1.', 'SPG2.')):
            raise ValueError
        data = json.loads(parse_b64(code[5:], 4096))
        cert = x509.load_der_x509_certificate(parse_b64(data['cert'], 1024))
        key = cert.public_key()
        node = node_id(key)
        cert.verify_directly_issued_by(cert)
        claim = grove.verified(DOMAIN, data['proof'], key.public_bytes_raw(), limit=2048)
        # Existing signed links remain service-only. Never infer consent from a version upgrade.
        if (code.startswith('SPG2.') != (claim.get('management') == 2)
                or fresh and not code.startswith('SPG2.')):
            raise ValueError
        if (claim['node'] != node or not RANDOM_ID.fullmatch(claim['link'])
                or cert.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, claim['link'])])
                or not isinstance(claim['name'], str) or not 1 <= len(claim['name']) <= 40
                or not isinstance(claim['realm'], str) or not claim['realm'].startswith('grv1-')
                or type(claim['port']) is not int or not 1 <= claim['port'] <= 65535
                or claim['host'] != public_host(claim['host']) or type(claim['issued']) is not int
                or not isinstance(claim['reply_to'], str)):
            raise ValueError
        if fresh and not -grove.CLOCK_SKEW <= int(time()) - claim['issued'] <= TTL:
            raise ValueError
        return {**claim, 'cert': data['cert']}
    except Exception as exc:
        raise PeerError('INVALID_REQUEST', '嫁接码无效、已过期或签名不匹配。') from exc


def digest(code):
    return sha256(code.encode('ascii')).hexdigest()


class Transport:
    def __init__(self, state, local, receive, disconnected=None):
        self.disconnected = disconnected
        self.state, self.local, self.receive = state, local, receive
        self.bindings = {}
        self.channels = {}
        self.directions: dict[str, str] = {}
        self.dialing = {}

    def detach(self, link, session):
        if self.channels.get(link) is session:
            del self.channels[link]
            self.directions.pop(link, None)
            session.writer.close()
            if self.disconnected:
                self.disconnected(link, session.connection_id)

    def configure(self, pairs):
        for link in self.bindings.keys() - pairs.keys():
            del self.bindings[link]
            if channel := self.channels.get(link):
                self.detach(link, channel)
            if task := self.dialing.pop(link, None):
                task.cancel()
        for link, codes in pairs.items():
            if link not in self.bindings:
                peer = inspect_code(codes[1], fresh=False)
                local = inspect_code(codes[0], fresh=False)
                self.bindings[link] = (local, peer, {})

    def context(self, link, server):
        local, peer, contexts = self.bindings[link]
        if server not in contexts:
            contexts[server] = tls_context(self.state.signing_key(), pem(peer['cert']), pem(local['cert']),
                                           self.state.directory, server=server)
        return contexts[server]

    async def identify(self, sock):
        # Leave a normal TLS ClientHello untouched for the Mesh listener.
        async with asyncio.timeout(DEADLINE):
            while True:
                try:
                    first = sock.recv(1, socket.MSG_PEEK)
                    break
                except BlockingIOError:
                    await asyncio.sleep(.01)
            if first != MAGIC:
                return None
            raw = b''
            while len(raw) < 33:
                part = await asyncio.get_running_loop().sock_recv(sock, 33 - len(raw))
                if not part:
                    raise EOFError
                raw += part
            link = raw[1:].decode('ascii')
            if link not in self.bindings:
                raise ValueError('Unknown graft')
            return link

    async def serve(self, link, reader, writer, *, inbound, authenticated=None):
        binding = self.bindings.get(link)
        if not binding or writer.get_extra_info('ssl_object').getpeercert(True) != parse_b64(binding[1]['cert'], 1024):
            raise ValueError('Unrecognized graft certificate')
        if authenticated:
            authenticated()
        # Deterministic winner when both endpoints can dial simultaneously.
        previous = self.channels.get(link)
        direction = 'inbound' if inbound else 'outbound'
        if previous:
            # Only authenticated handshakes during one continuous connection count.
            if not previous.closed:
                if self.directions.get(link, direction) != direction:
                    direction = 'both'
                if inbound != (self.local > binding[1]['node']):
                    self.directions[link] = direction
                    return
            self.detach(link, previous)

        async def handle(method, params):
            if method != METHOD or self.channels.get(link) is not session:
                raise PeerError('DENIED', '此操作仅限本 Grove。')
            return await self.receive(link, params, session.connection_id)

        session = Session(reader, writer, handle)
        self.channels[link] = session
        self.directions[link] = direction
        try:
            await session.run()
        finally:
            self.detach(link, session)

    async def dial(self, link, peer):
        host = peer['host']
        sock = socket.socket(socket.AF_INET6 if ':' in host else socket.AF_INET)
        sock.setblocking(False)
        writer = None
        try:
            loop = asyncio.get_running_loop()
            async with asyncio.timeout(2 * DEADLINE):
                await loop.sock_connect(sock, (host, peer['port']))
                await loop.sock_sendall(sock, MAGIC + link.encode('ascii'))
                reader, writer = await asyncio.open_connection(sock=sock, ssl=self.context(link, False),
                    server_hostname='graft.invalid', ssl_shutdown_timeout=1)
            await self.serve(link, reader, writer, inbound=False)
        except (OSError, ValueError, EOFError, ExceptionGroup, KeyError) as exc:
            logger.debug('Graft bridge waiting: %s', exc)
        finally:
            if writer:
                writer.close()
                with suppress(OSError, TimeoutError):
                    await asyncio.wait_for(writer.wait_closed(), 2)
            else:
                sock.close()

    def reconnect(self):
        for link, (_, peer, _) in self.bindings.items():
            task = self.dialing.get(link)
            if peer['host'] and link not in self.channels and (task is None or task.done()):
                self.dialing[link] = asyncio.create_task(self.dial(link, peer))

    async def close(self):
        tasks = list(self.dialing.values())
        self.configure({})
        await asyncio.gather(*tasks, return_exceptions=True)

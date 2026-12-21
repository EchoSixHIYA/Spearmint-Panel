"""Short-lived, signed, link-local hints for existing Grove peers only."""
from contextlib import suppress
from dataclasses import dataclass
from hashlib import sha256
import json
import socket
import time

from cryptography.exceptions import InvalidSignature

from ..mesh_binding import active_addresses, on_link
from .credentials import certificate, fingerprint, is_current
from .pairing import Pair, check_port
from .protocol import decode_json
from .signed import SignedRecord


GROUP = '239.255.77.76'
PORT = 18767
INTERVAL = 5
LIFETIME = 20
MAX_PACKET = 1024
MAX_INTERFACES = 8


def preferred_sources(interfaces):
    """Choose one reachable source per overlapping LAN without transmitting a probe."""
    groups = {}
    for ip, net in interfaces.items():
        if net and net.version == 4 and net.is_private and net.prefixlen < 32:
            groups.setdefault(net, []).append(ip)
    preferred = {}
    for net, addresses in groups.items():
        if len(addresses) < 2:
            continue
        # A UDP connect resolves the kernel's route without sending a datagram.
        # Do not allow a VPN or a host route to broaden the listener set.
        target = next((str(host) for host in net.hosts() if str(host) not in interfaces), None)
        if target:
            with suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                route.connect((target, PORT))
                source = route.getsockname()[0]
                if source in addresses:
                    preferred[net] = source
    return preferred


def tag(realm, node):
    return sha256(f'{realm}/{node}'.encode()).hexdigest()[:32]


def beacon(realm, mesh, node, endpoint, key, issued):
    address, port = endpoint
    record = SignedRecord.create(f'lan {realm} {mesh}', {
        'peer': tag(realm, node), 'ip': address, 'port': port, 'issued': issued,
    }, key)
    return json.dumps(record.wire(), separators=(',', ':')).encode()


def announce(address, subnet, packet):
    """Send from the actual listener NIC even with a competing VPN default route."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
        sender.setblocking(False)
        sender.bind((address, 0))
        with suppress(OSError):
            sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(address))
            sender.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
            sender.sendto(packet, (GROUP, PORT))
        # Some switches silently drop multicast even after a successful join.
        # Reuse the signed envelope. Duplicate copies are ignored by issued time.
        if subnet.prefixlen <= 30:
            sender.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sender.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
            sender.sendto(packet, (str(subnet.broadcast_address), PORT))


@dataclass(frozen=True)
class Hint:
    pair: Pair
    endpoint: tuple[str, int]
    issued: int


class LanDiscovery:
    def __init__(self):
        self.interfaces = {}
        self.preferred = {}
        self.realm = None
        self.records: dict[str, Hint] = {}
        self.sock = None
        self.refresh_at = self.send_at = self.retry_at = 0
        self.sent = ()
        self.last_error = None

    def close(self):
        if self.sock is not None:
            self.sock.close()
            self.sock = None
        self.sent = ()

    def refresh(self):
        """Called off the event loop. Don't flush good links on a transient OS error."""
        try:
            addresses = active_addresses()
            return addresses, preferred_sources(addresses)
        except (OSError, ValueError):
            return None, None

    def configure(self, interfaces, now, preferred=None):
        self.refresh_at = now + 4
        if interfaces is not None:
            self.preferred = preferred or {}
        if interfaces is not None and interfaces != self.interfaces:
            self.close()
            self.interfaces = interfaces
            self.retry_at = 0

    def addresses(self):
        return tuple(ip for ip, net in self.interfaces.items()
                     if net and net.version == 4 and net.is_private and net.prefixlen < 32)[:MAX_INTERFACES]

    def sources(self, primary):
        addresses = self.addresses()
        choices = {}
        for ip in (primary, *addresses):
            if ip in addresses:
                net = self.interfaces[ip]
                preferred = self.preferred.get(net)
                choices.setdefault(net, preferred if preferred in addresses else ip)
        return tuple(choices.values())

    def open(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(('', PORT))
            sock.setblocking(False)
            for ip in self.addresses():
                with suppress(OSError):
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                    socket.inet_aton(GROUP) + socket.inet_aton(ip))
        except BaseException:
            sock.close()
            raise
        self.sock = sock
        self.last_error = None

    def accept(self, packet, source, peers, now):
        if len(packet) > MAX_PACKET or not on_link(source, self.interfaces):
            return
        try:
            record = SignedRecord.parse(decode_json(packet), limit=512)
            data = record.payload()
            if data.keys() != {'peer', 'ip', 'port', 'issued'} or data['ip'] != source:
                return
            pair = peers.get(data['peer'])
            issued, port = data['issued'], data['port']
            if (not pair or not pair.enabled or pair.legacy or pair.ingress_only and not pair.source_observed
                    or type(issued) is not int or type(port) is not int or not now - LIFETIME < issued <= now + 5):
                return
            check_port(port)
            old = self.records.get(pair.node_id)
            if old and old.issued >= issued:
                return
            leaf = certificate(pair.remote_pem)
            if not is_current(leaf) or fingerprint(leaf) != pair.fingerprint:
                return
            record.verify(f'lan {self.realm} {pair.mesh_id}', leaf.public_key())
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError, InvalidSignature):
            return
        self.records[pair.node_id] = Hint(pair, (source, port), issued)

    def tick(self, directory, pairs, automatic, listeners, now):
        trust = directory.members
        realm = trust.realm_id if trust and trust.mobile else None
        if realm != self.realm:
            self.records.clear()
            self.realm = realm
            self.sent = ()
        peers = {tag(realm, node): pairs[node] for node in automatic
                 if node in pairs and node in trust.origins} if realm else {}
        wall = int(time.time())
        self.records = {node: item for node, item in self.records.items()
                        if peers.get(tag(realm, node)) == item.pair and wall - LIFETIME < item.issued <= wall + 5
                        and on_link(item.endpoint[0], self.interfaces)}
        if not peers or not self.addresses():
            self.close()
            return
        if now < self.retry_at:
            return
        try:
            if self.sock is None:
                self.open()
            # Bound work even on a noisy or hostile segment.
            for _ in range(64):
                try:
                    packet, sender = self.sock.recvfrom(MAX_PACKET + 1)
                except BlockingIOError:
                    break
                except OSError as exc:
                    if getattr(exc, 'winerror', None) == 10040:  # Oversize datagram.
                        continue
                    raise
                self.accept(packet, sender[0], peers, wall)
            if now >= self.send_at or self.sent != listeners:
                self.send_at, self.sent = now + INTERVAL, listeners
                mesh = next(iter(peers.values())).mesh_id
                for endpoint in listeners:
                    if endpoint[0] not in self.addresses():
                        continue
                    packet = beacon(realm, mesh, directory.local_id, endpoint, directory.key, wall)
                    with suppress(OSError):
                        announce(endpoint[0], self.interfaces[endpoint[0]], packet)
        except OSError as exc:
            self.last_error = str(exc)
            self.retry_at = now + INTERVAL
            self.close()

    def endpoint(self, node):
        hint = self.records.get(node)
        if hint and hint.issued > time.time() - LIFETIME:
            return hint.endpoint
        return None

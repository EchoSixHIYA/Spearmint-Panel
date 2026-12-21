"""Wake a paired member from an authenticated, previously shared IPv4 LAN."""
from ipaddress import ip_address, ip_network
import json
import re
import socket
import time
from threading import Lock

import psutil

from ..mesh_binding import active_addresses, on_link
from ..onboarding import write_private
from ..state import audit
from .credentials import NODE_ID
from .grove_endpoints import mesh_transport_members
from .protocol import PeerError


METHOD = 'mesh.wake_profile.v1'
FILE = 'lan-wake.json'
RETENTION = 30 * 86400
_LOCK = Lock()
_last = {}


def mac_bytes(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{12}', value):
        raise ValueError('Invalid LAN address')
    raw = bytes.fromhex(value)
    if raw[0] & 1 or not any(raw):
        raise ValueError('Not a unicast MAC')
    return raw


def local_mac(ip):
    for entries in psutil.net_if_addrs().values():
        if any(e.family == socket.AF_INET and e.address == ip for e in entries):
            for e in entries:
                if e.family == psutil.AF_LINK:
                    return mac_bytes(e.address.replace(':', '').replace('-', '')).hex()
    raise ValueError('Unknown LAN adapter')


def profile(link):
    if not link.lan or not on_link(link.address, active_addresses(), link.local_ip):
        raise ValueError('Not a direct LAN connection')
    return {'mac': local_mac(link.local_ip)}


def read(path):
    try:
        data = json.loads(path.read_bytes())
    except (FileNotFoundError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def remember(state, trust, link, response):
    if (not isinstance(response, dict) or response.keys() != {'mac'} or not link.lan
            or link.pair.node_id not in trust.origins or not trust.mobile):
        return
    net = active_addresses().get(link.local_ip)
    if not net or net.version != 4 or net.prefixlen >= 31 or not on_link(link.address, {link.local_ip: net}):
        return
    record = {'realm': trust.realm_id, 'leaf': link.pair.fingerprint, 'mac': mac_bytes(response['mac']).hex(),
              'adapter': local_mac(link.local_ip), 'network': str(net), 'seen': int(time.time())}
    path = state.directory / FILE
    with _LOCK:
        previous = read(path)
        records = {n: r for n, r in previous.items() if n in trust.origins and isinstance(r, dict)
                   and r.get('realm') == trust.realm_id and type(r.get('seen')) is int
                   and 0 <= record['seen'] - r['seen'] < RETENTION}
        old = records.get(link.pair.node_id)
        if old and record['seen'] - old['seen'] < 86400 and old == dict(record, seen=old['seen']):
            return
        records[link.pair.node_id] = record
        write_private(path, json.dumps(records, separators=(',', ':')).encode())


def destination(record, interfaces, now):
    if type(record.get('seen')) is not int or not 0 <= now - record['seen'] < RETENTION:
        return None
    net = ip_network(record['network'])
    if net.version != 4 or not net.is_private or not 8 <= net.prefixlen <= 30:
        return None
    for local, subnet in interfaces.items():
        if subnet == net and ip_address(local) in net and local_mac(local) == record['adapter']:
            return local, str(net.broadcast_address), mac_bytes(record['mac'])
    return None


def send_magic(local, broadcast, mac):
    packet = b'\xff' * 6 + mac * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.bind((local, 0))
        sock.sendto(packet, (broadcast, 9))


def request(state, manager, actor, body):
    target = body.get('node_id')
    send = body.get('send')
    if (not manager or body.keys() != {'node_id', 'send'} or type(send) is not bool
            or not isinstance(target, str) or not NODE_ID.fullmatch(target) or target == manager.local_id):
        raise PeerError('INVALID_REQUEST', 'Invalid wake target')
    with state.connect(write=send, read_only=not send) as db:
        actor.require(db)
        trust = mesh_transport_members(db, manager.local_id)
        current = manager.admitted.get(target)
        if (not trust or not trust.mobile or target not in trust.origins or not current or current.legacy
                or target not in manager.automatic_members):
            return {'available': False}
        # Check current membership, suppression and the certificate again, including
        # when an operator leaves the wake dialog open across a Grove transition.
        from .pairing import configured
        from .quarantine import entries
        from .mesh_policy import member_allowed
        if (configured(db, target) != current or target in entries(db)
                or not member_allowed(db, current.mesh_id, target)):
            return {'available': False}
        path = state.directory / FILE
        with _LOCK:
            record = read(path).get(target)
            if (not isinstance(record, dict) or record.get('realm') != trust.realm_id
                    or record.get('leaf') != current.fingerprint):
                return {'available': False}
            try:
                dest = destination(record, active_addresses(), int(time.time()))
            except (KeyError, TypeError, ValueError, OSError):
                dest = None
            if not dest:
                return {'available': False}
            if send:
                now = time.monotonic()
                if now - _last.get(target, float('-inf')) < 10:
                    raise PeerError('WAKE_WAIT', 'Please wait before repeating wake')
                try:
                    send_magic(*dest)
                except OSError as exc:
                    raise PeerError('WAKE_FAILED', 'Wake packet could not be sent') from exc
                _last[target] = now
                identity = getattr(actor, 'actor', actor)
                audit(db, identity.operation_actor, identity.address, 'mesh.wake_sent', target)
            return {'available': True, 'sent': send}

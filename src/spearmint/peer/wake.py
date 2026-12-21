"""Wake a paired member from an authenticated, previously shared IPv4 LAN."""
import json
import re
import socket
import sys
import time
from threading import Lock

import psutil

from ..mesh_binding import active_addresses, on_link
from ..onboarding import write_private
from ..state import audit
from .credentials import NODE_ID
from .grove_endpoints import mesh_transport_members
from .protocol import PeerError, WAKE_PROFILE_METHOD as METHOD
from .wake_adapters import priority


FILE = 'lan-wake-v2.json'
RETENTION = 30 * 86400
MAX_NICS = 4
MAX_ROUTES = MAX_NICS * MAX_NICS
_LOCK = Lock()
_last = {}


def mac_bytes(value):
    if not isinstance(value, str) or not re.fullmatch(r'[0-9a-fA-F]{12}', value):
        raise ValueError('Invalid LAN address')
    raw = bytes.fromhex(value)
    if raw[0] & 1 or not any(raw):
        raise ValueError('Not a unicast MAC')
    return raw


def local_mac(ip, snapshot=None):
    for entries in (psutil.net_if_addrs() if snapshot is None else snapshot).values():
        if any(e.family == socket.AF_INET and e.address == ip for e in entries):
            for e in entries:
                if e.family == psutil.AF_LINK:
                    return mac_bytes(e.address.replace(':', '').replace('-', '')).hex()
    raise ValueError('Unknown LAN adapter')


def _lan_adapters(link):
    interfaces = active_addresses()
    net = interfaces.get(link.local_ip)
    if (not link.lan or not net or net.version != 4 or not net.is_private
            or not 8 <= net.prefixlen <= 30 or not on_link(link.address, interfaces, link.local_ip)):
        raise ValueError('Not a direct LAN connection')
    snapshot = psutil.net_if_addrs()
    names = {e.address: name for name, entries in snapshot.items()
             for e in entries if e.family == socket.AF_INET}
    candidates = {}
    for ip, network in interfaces.items():
        if network != net:
            continue
        try:
            mac = local_mac(ip, snapshot)
        except (ValueError, OSError):
            continue
        candidates[mac] = names.get(ip, '')
    if not candidates:
        raise ValueError('No LAN adapter')
    ordered = list(candidates)
    if len(ordered) > 1:
        ordered.sort(key=lambda mac: priority(candidates[mac]), reverse=True)
    return str(net), ordered[:MAX_NICS]


def profile(link):
    _, macs = _lan_adapters(link)
    return {'macs': macs}


def read(path):
    try:
        data = json.loads(path.read_bytes())
    except (FileNotFoundError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _routes(record, now):
    if not isinstance(record, dict) or not isinstance(record.get('routes'), list):
        return
    for item in record['routes'][:MAX_ROUTES]:
        if (isinstance(item, dict) and type(item.get('seen')) is int
                and 0 <= now - item['seen'] < RETENTION
                and all(isinstance(item.get(k), str) for k in ('network', 'adapter', 'mac'))):
            yield (item['network'], item['adapter'], item['mac']), item['seen']


def remember(state, trust, link, response):
    if (not isinstance(response, dict) or response.keys() != {'macs'} or not link.lan
            or link.pair.node_id not in trust.origins or not trust.mobile):
        return
    values = response['macs']
    if not isinstance(values, list) or not 1 <= len(values) <= MAX_NICS:
        return
    macs = list(dict.fromkeys(mac_bytes(value).hex() for value in values))
    network, adapters = _lan_adapters(link)
    now = int(time.time())
    path = state.directory / FILE
    with _LOCK:
        previous = read(path)
        records = {n: r for n, r in previous.items() if n in trust.origins and isinstance(r, dict)
                   and r.get('realm') == trust.realm_id and any(_routes(r, now))}
        old = records.get(link.pair.node_id)
        history = dict(_routes(old, now)) if old and old.get('leaf') == link.pair.fingerprint else {}
        routes = {}
        for mac in macs:
            for adapter in adapters:
                key = network, adapter, mac
                seen = history.pop(key, now)
                routes[key] = now if now - seen >= 86400 else seen
        # A transiently down NIC retains its own expiry, even if Wi-Fi stays up.
        routes.update(history)
        items = [{'network': net, 'adapter': nic, 'mac': mac, 'seen': seen}
                 for (net, nic, mac), seen in list(routes.items())[:MAX_ROUTES]]
        record = dict(realm=trust.realm_id, leaf=link.pair.fingerprint, routes=items)
        if old == record and len(records) == len(previous):
            return
        records[link.pair.node_id] = record
        write_private(path, json.dumps(records, separators=(',', ':')).encode())


def send_magic(local, broadcast, mac):
    packet = b'\xff' * 6 + mac * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        if sys.platform == 'linux':
            from .lan_egress import _linux_interface
            _linux_interface(sock, local)
        sock.bind((local, 0))
        sock.sendto(packet, (broadcast, 9))


def destinations(record, interfaces, now):
    local_ips = {}
    snapshot = psutil.net_if_addrs()
    for local, net in interfaces.items():
        if not net or net.version != 4 or not net.is_private or not 8 <= net.prefixlen <= 30:
            continue
        try:
            local_ips.setdefault((str(net), local_mac(local, snapshot)), local)
        except (OSError, ValueError):
            continue
    for (network, adapter, mac), _ in _routes(record, now):
        local = local_ips.get((network, adapter))
        if local:
            try:
                yield local, str(interfaces[local].broadcast_address), mac_bytes(mac)
            except ValueError:
                continue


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
            routes = list(destinations(record, active_addresses(), int(time.time())))
            if not routes:
                return {'available': False}
            if send:
                now = time.monotonic()
                if now - _last.get(target, float('-inf')) < 10:
                    raise PeerError('WAKE_WAIT', 'Please wait before repeating wake')
                _last[target] = now
                # UDP send success cannot confirm delivery through an AP/bridge.
                sent = False
                for dest in routes:
                    try:
                        send_magic(*dest)
                        sent = True
                    except OSError:
                        continue
                if not sent:
                    raise PeerError('WAKE_FAILED', 'Wake packet could not be sent')
                identity = getattr(actor, 'actor', actor)
                audit(db, identity.operation_actor, identity.address, 'mesh.wake_sent', target)
            return {'available': True, 'sent': send}

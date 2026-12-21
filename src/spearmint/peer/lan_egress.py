"""Compare local interfaces to the *same* admitted IPv4 LAN destination."""
import asyncio
from collections import deque
from contextlib import suppress
from dataclasses import dataclass, field
import errno
from secrets import token_bytes
import socket
from statistics import median
import struct
import sys
import time

import psutil

from ..mesh_binding import on_link


TIMEOUT = .6
FRESH = 90
INTERVAL = 10
HOLD = 45
WINDOW = 6
CAPABILITY = 'mesh.egress.v1'
PROBE = 'mesh.egress.probe'
MOVE = 'mesh.egress.move'


def _linux_interface(sock, source):
    # Linux has a weak host model. Binding an address alone may still transmit
    # over the other NIC when both have the same connected prefix.
    for name, entries in psutil.net_if_addrs().items():
        if any(item.family == socket.AF_INET and item.address == source for item in entries):
            index = socket.if_nametoindex(name)
            try:
                sock.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_UNICAST_IF', 50), struct.pack('!I', index))
            except OSError as exc:
                # Some runtimes (including user-mode ARM emulation) only
                # implement the socket-level interface selector.
                if exc.errno != errno.ENOPROTOOPT:
                    raise
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, name.encode() + b'\0')
            return
    raise OSError('LAN interface no longer present')


def _linux_echo(source, target):
    # Unprivileged ping sockets only. Do not request raw socket permissions.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP) as sock:
        _linux_interface(sock, source)
        sock.bind((source, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        sock.settimeout(TIMEOUT)
        payload = token_bytes(12)
        start = time.monotonic()
        sock.sendto(struct.pack('!BBHHH', 8, 0, 0, 0, 1) + payload, (target, 0))
        response, sender = sock.recvfrom(128)
        if sender[0] == target and response[:2] == b'\x00\x00' and response[8:] == payload:
            return (time.monotonic() - start) * 1000
        return None


def _windows_echo(source, target):
    # The IP Helper API reports wire RTT without launching ping.exe.
    import ctypes as c

    class Options(c.Structure):
        _fields_ = [('ttl', c.c_ubyte), ('tos', c.c_ubyte), ('flags', c.c_ubyte),
                    ('size', c.c_ubyte), ('data', c.c_void_p)]

    api = c.WinDLL('iphlpapi.dll')
    api.IcmpCreateFile.restype = c.c_void_p
    api.IcmpCloseHandle.argtypes = [c.c_void_p]
    send = api.IcmpSendEcho2Ex
    send.argtypes = [c.c_void_p] * 4 + [c.c_uint32, c.c_uint32, c.c_void_p, c.c_uint16,
                                       c.c_void_p, c.c_void_p, c.c_uint32, c.c_uint32]
    handle = api.IcmpCreateFile()
    if handle in (None, c.c_void_p(-1).value):
        return None
    try:
        reply = c.create_string_buffer(128)
        payload = token_bytes(12)
        src, dst = (int.from_bytes(socket.inet_aton(ip), 'little') for ip in (source, target))
        if send(handle, None, None, None, src, dst, payload, len(payload), c.byref(Options(ttl=1)),
                reply, len(reply), int(TIMEOUT * 1000)):
            address, status, elapsed = struct.unpack_from('<III', reply)
            if address == dst and not status:
                return float(elapsed)
        return None
    finally:
        api.IcmpCloseHandle(handle)


def echo(source, target):
    with suppress(OSError, ValueError, AttributeError):
        if sys.platform == 'win32':
            return _windows_echo(source, target)
        if sys.platform.startswith('linux'):
            return _linux_echo(source, target)
    return None


async def open_bound(source, address, port, **kwargs):
    if not sys.platform.startswith('linux'):
        return await asyncio.open_connection(address, port, local_addr=(source, 0), **kwargs)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        await asyncio.to_thread(_linux_interface, sock, source)
        sock.setblocking(False)
        sock.bind((source, 0))
        await asyncio.get_running_loop().sock_connect(sock, (address, port))
        return await asyncio.open_connection(sock=sock, **kwargs)
    except BaseException:
        sock.close()
        raise


def cost(samples):
    replies = [ms for ms in samples if ms is not None]
    if not replies:
        return float('inf')
    typical = median(replies)
    # Penalize both jitter and loss, without switching on a single outlier.
    jitter = median(abs(ms - typical) for ms in replies)
    return typical + jitter + 500 * (len(samples) - len(replies)) / len(samples)


@dataclass
class Comparison:
    target: str
    sources: tuple[str, ...]
    history: dict = field(init=False)
    sampled: float = -float('inf')
    selected: str | None = None
    challenger: str | None = None
    wins: int = 0
    hold_until: float = 0
    failed: dict = field(default_factory=dict)
    using_tls: bool = False

    def __post_init__(self):
        self.reset()

    def reset(self):
        self.history = {ip: deque(maxlen=WINDOW) for ip in self.sources}
        self.selected = self.challenger = None
        self.wins = 0

    def record(self, now, readings, current):
        if now - self.sampled >= FRESH:
            self.reset()
        self.sampled = now
        for ip, value in readings.items():
            self.history[ip].append(value)
        choices = [ip for ip in self.sources if readings[ip] is not None and self.failed.get(ip, 0) <= now]
        best = min(choices, key=lambda ip: cost(self.history[ip]), default=None)
        incumbent = current if current in self.history else self.selected
        self.selected = incumbent
        if not best or not incumbent or best == incumbent or self.failed.get(incumbent, 0) > now:
            self.wins, self.challenger = 0, None
            if not incumbent or self.failed.get(incumbent, 0) > now:
                self.selected = best
            return
        old, new = self.history[incumbent], self.history[best]
        score = cost(old)
        # Require a real, repeated advantage. A single lost echo can be ICMP
        # rate limiting, not a broken data path.
        better = (cost(new) + 8 < score * .8 and
                  (readings[incumbent] is None or readings[best] + 8 < readings[incumbent] * .8))
        self.wins = (self.wins + 1 if self.challenger == best else 1) if better else 0
        self.challenger = best
        if self.wins >= 2 and len(old) >= 3 and now >= self.hold_until:
            self.selected = best

    def source(self, now):
        if now - self.sampled >= FRESH:
            return None
        if self.selected and self.failed.get(self.selected, 0) <= now:
            return self.selected
        if any(until > now for until in self.failed.values()):
            # If echo is blocked, still try the other NIC after a failed dial.
            return next((ip for ip in self.sources if self.failed.get(ip, 0) <= now), None)
        return None

    def failure(self, source, now):
        if source in self.sources:
            self.failed[source] = now + 30
            self.wins = 0
            if source == self.selected:
                self.selected = None

    def move_to(self, current, now):
        if (self.wins >= 2 and now >= self.hold_until and self.selected != current
                and self.selected == self.challenger and self.selected == self.source(now)):
            return self.selected
        return None

    def status(self, now):
        if now - self.sampled >= FRESH:
            return None
        return {'preferred': self.source(now), 'method': 'tls' if self.using_tls else 'icmp', 'samples': [
            {'source': ip, 'sent': len(values), 'lost': values.count(None),
             'median_ms': round(median(good), 1) if (good := [v for v in values if v is not None]) else None}
            for ip, values in self.history.items()]}


def candidates(target, lan):
    return tuple(ip for ip in lan.addresses() if on_link(target, lan.interfaces, ip))


class Egress:
    """One recent comparison per member. Never sample unrelated or public hosts."""

    def __init__(self):
        self.paths = {}
        self.tasks = {}
        self.slots = asyncio.Semaphore(4)

    def configure(self, node, target, lan):
        sources = candidates(target, lan) if target else ()
        path = self.paths.get(node)
        if path and (path.target != target or path.sources != sources):
            self.paths.pop(node)
            if task := self.tasks.get(node):
                task.cancel()
            path = None
        if path is None and len(sources) > 1:
            self.paths[node] = path = Comparison(target, sources)
        return path

    async def sample(self, path, current, probe=None):
        async def measure(ip):
            async with self.slots:
                return await asyncio.to_thread(echo, ip, path.target)

        if probe:
            # Limit fallback handshakes to one at a time. Do not conflate
            # measurements of a TLS handshake with ICMP response times.
            readings = {ip: await probe(ip) for ip in path.sources}
        else:
            values = await asyncio.gather(*(measure(ip) for ip in path.sources))
            readings = dict(zip(path.sources, values))
        if path.using_tls != bool(probe):
            path.reset()
            path.using_tls = bool(probe)
        path.record(asyncio.get_running_loop().time(), readings, current)

    def schedule(self, node, path, current, probe=None):
        if node not in self.tasks and len(self.tasks) < 4:
            task = asyncio.create_task(self.sample(path, current, probe))
            self.tasks[node] = task

            def done(result):
                self.tasks.pop(node, None)
                if not result.cancelled():
                    result.result()

            task.add_done_callback(done)
        return self.tasks.get(node)

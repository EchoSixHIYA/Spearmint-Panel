import asyncio
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager, contextmanager, suppress
from dataclasses import dataclass, field, replace
import errno
from ipaddress import ip_address, ip_network
import json
import logging
import os
from pathlib import Path
from secrets import randbelow, token_hex
import socket
import sqlite3
import tempfile
from threading import Lock
import time

from cryptography import x509

from ..state import State, StateError
from ..mesh_binding import manual_listener, on_link
from . import lan_egress
from .lan import LanDiscovery
from ..platforms import boot_id, process_start, replace_file
from .credentials import fingerprint, node_id, tls_context
from .discovery import METHOD as PEX_METHOD, AddressPolicy, Endpoint, enable_default_forwarding, network_view, public_config
from .grove_endpoints import GroveEndpoints, mesh_transport_members
from .mesh_policy import METHOD as POLICY_METHOD, member_allowed, member_set
from .pairing import Pair, configured, members
from .quarantine import entries as quarantine_entries
from .protocol import DEADLINE, RELAY_CAPABILITY, WAKE_PROFILE_METHOD, PeerError, ProtocolError, encode, receive
from .routing import CAPABILITY as ROUTING_CAPABILITY, MULTIPATH_CAPABILITY
from .observations import DIAL_CAPABILITY, METHOD as OBSERVE_METHOD
from .neighbors import LIMIT as NEIGHBORS, Neighbors
from .session import Session, close_stream, session_busy


logger = logging.getLogger(__name__)
HANDSHAKES = 4
DIRECTION_HANDSHAKES = HANDSHAKES - 1
INBOUND_FAILURE_DELAY = 1.0
INBOUND_FAILURE_SOURCES = 512
MESH_CAPABILITY = "mesh.v2"
RPC_CAPABILITIES = ("peer.ping", "catalog.sync", "service.status", "service.logs", POLICY_METHOD, "grove.identity.get")
LEGACY_OPERATION_CAPABILITIES = ("operation.prepare", "operation.submit", "operation.get")
LINK_ERRORS = (OSError, ValueError, EOFError, sqlite3.Error, ExceptionGroup)
RpcHandler = Callable[[Pair, str, dict], Awaitable[dict]]


def read_runtime(state: State) -> dict | None:
    try:
        status = json.loads((state.directory / "peer-runtime.json").read_bytes())
        if status["boot_id"] == boot_id() and process_start(int(status["pid"])) == status["process_start"]:
            return status["peer"]
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        pass
    return None


async def diagnostic_rpc(_pair: Pair, method: str, params: dict) -> dict:
    if method != "peer.ping":
        raise PeerError("UNSUPPORTED_METHOD", "Unsupported Peer RPC method")
    if params:
        raise PeerError("INVALID_REQUEST", "peer.ping expects empty parameters")
    return {"status": "ok"}


def error_message(error: BaseException) -> str:
    if isinstance(error, BaseExceptionGroup):
        return error_message(error.exceptions[0])
    return str(error) or type(error).__name__


@dataclass(frozen=True)
class GroveIngress:
    realm_id: str
    member_origin: str


@dataclass(frozen=True)
class GroveLan:
    realm_id: str
    member_origin: str
    endpoint: Endpoint


GroveAddress = tuple[str, str, bool] | GroveIngress | GroveLan


def inactive_grove_members(db) -> set[str]:
    return {row[0] for row in db.execute('''SELECT node_id FROM grove_member WHERE enabled=0
                                            UNION SELECT node_id FROM grove_member_departure''')}


@dataclass(eq=False)
class Neighbor:
    pair: Pair
    session: Session
    generation: str
    rank: tuple[bool, str]
    initiator: str
    connected_at: float
    address: str
    capabilities: frozenset[str]
    grove_address: GroveAddress | None = None
    dialed_endpoint: Endpoint | None = None
    lan: bool = False
    local_ip: str | None = None

    # Both peers can complete a handshake before rank selects one live session.
    # Keep evidence only for this continuous adjacency, never for routing decisions.
    dialers: set[str] = field(default_factory=set, init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        self.dialers.add(self.initiator)

    @property
    def dial_direction(self) -> str:
        if len(self.dialers) > 1:
            return 'both'
        return 'inbound' if self.initiator == self.pair.node_id else 'outbound'


class PeerManager:
    def __init__(self, state: State, local_id: str, handler: RpcHandler = diagnostic_rpc, *,
                 dial_enabled: bool = True) -> None:
        self.state = state
        self.local_id = local_id
        self.handler = handler
        self.dial_enabled = dial_enabled
        self.graft_transport = None
        self.use_system_egress = False
        self.unavailable_bind_ip: str | None = None
        self.pairs: dict[str, Pair] = {}
        self.admitted: dict[str, Pair] = {}
        self.quarantines: dict[str, dict] = {}
        self.neighbors: dict[str, Neighbor] = {}
        self.states: dict[str, dict] = {}
        self.established: dict[str, int] = {}
        self.discovery_enabled = False
        self.networks: dict[str, tuple[AddressPolicy, ...]] = {}
        self.endpoints: dict[str, tuple[Endpoint, ...]] = {}
        self.grove_endpoints: GroveEndpoints | None = None
        self.automatic_members: set[str] = set()
        self.lan = LanDiscovery()
        self.egress = lan_egress.Egress()
        self.moving: set[str] = set()
        self.manual_address = False
        self.extra_listeners = frozenset()
        self.listening = False
        self.listener_address: str | None = None
        self.listener_port: int | None = None
        self._pending_lock = Lock()
        self._pending_listener: tuple[str, int, float, socket.socket] | None = None
        self.forwarding_enabled = False
        self.control_handler: Callable[[Neighbor, dict], None] | None = None
        self.routing_status: Callable[[], dict] | None = None
        self.relay_enabled = False
        self.adaptive = False
        self.scheduler: Neighbors | None = None
        self.neighbor_lost: Callable[[Neighbor], None] | None = None
        self.relay_busy: Callable[[Neighbor], bool] | None = None
        self.neighbor_ready: Callable[[Neighbor], None] | None = None
        self.listener_error: str | None = None
        self.handshakes = 0
        self.outbound_handshakes = 0
        self.peak_handshakes = 0
        self.runtime_path = self.state.directory / "peer-runtime.json"

    @property
    def pair(self) -> Pair | None:
        return next((pair for pair in self.pairs.values() if pair.legacy), None)

    @property
    def connection(self) -> Session | None:
        pair = self.pair
        return self.connection_for(pair.node_id) if pair else None

    def connection_for(self, node_id: str) -> Session | None:
        neighbor = self.neighbors.get(node_id)
        return neighbor.session if neighbor else None

    def status_for(self, pair: Pair) -> dict:
        quarantine = self.quarantines.get(pair.node_id)
        if quarantine:
            return {**pair.public_data(), 'status': 'quarantined', 'local_quarantine': quarantine}
        neighbor = self.neighbors.get(pair.node_id)
        if neighbor and not neighbor.session.closed:
            status = {"status": "online", "session_id": neighbor.generation, "tls": "TLSv1.3",
                      "connected_at": neighbor.connected_at, "initiator_node_id": neighbor.initiator,
                      "connected_ip": neighbor.address, "lan_direct": neighbor.lan, "dial_direction": neighbor.dial_direction,
                      **neighbor.session.link_metrics()}
            if path := self.egress.paths.get(pair.node_id):
                status['lan_egress'] = path.status(time.monotonic())
                status['local_ip'] = neighbor.local_ip
        elif self.listener_error and pair.node_id in self.admitted:
            status = {"status": "error", "detail": self.listener_error}
        else:
            status = self.states.get(pair.node_id, {"status": "unreachable" if pair.enabled else "disabled"})
        result = {**pair.public_data(), **status, 'local_quarantine': None,
                  "reconnects": max(0, self.established.get(pair.node_id, 0) - 1)}
        if pair.node_id in self.automatic_members:
            result['automatic_endpoint'] = next(iter(self.endpoints.get(pair.node_id, ())), None)
        if self.scheduler:
            result['neighbor_use'] = self.scheduler.status_for(pair.node_id)
        return result

    def close_neighbor(self, neighbor: Neighbor, reason: str) -> bool:
        node = neighbor.pair.node_id
        if self.neighbors.get(node) is not neighbor:
            return False
        self.neighbors.pop(node)
        self.states[node] = {'status': 'backoff', 'detail': reason}
        if self.neighbor_lost is not None:
            self.neighbor_lost(neighbor)
        neighbor.session.writer.transport.abort()
        return True

    def statuses(self) -> list[dict]:
        return [self.status_for(pair) for pair in self.pairs.values()]

    @property
    def status(self) -> dict:
        pair = self.pair
        if pair:
            return self.status_for(pair)
        if self.listener_error and not self.neighbors:
            return {"status": "error", "detail": self.listener_error}
        return {"status": "online" if self.neighbors else ("listening" if self.admitted else "disabled")}

    def publish(self, status: dict) -> None:
        pid = os.getpid()
        data = {"pid": pid, "process_start": process_start(pid), "boot_id": boot_id(), "peer": status}
        with tempfile.NamedTemporaryFile(dir=self.state.directory, prefix=".peer-runtime-", delete=False) as stream:
            path = Path(stream.name)
            try:
                stream.write(json.dumps(data).encode("utf-8"))
                stream.close()
                replace_file(path, self.runtime_path)
            finally:
                path.unlink(missing_ok=True)

    def read_neighbor(self, node_id: str, ip: str, grove_address: GroveAddress | None) -> Pair | None:
        with self.state.connect() as db:
            db.execute("BEGIN")
            pair = configured(db, node_id)
            if pair is None or not pair.enabled or not member_allowed(db, pair.mesh_id, pair.node_id):
                return None
            if not pair.legacy and node_id in inactive_grove_members(db):
                return None
            if pair.ingress_only and not db.execute('SELECT 1 FROM grove_member WHERE node_id=? AND enabled=1', (node_id,)).fetchone():
                return None
            if pair.source_ip == ip and grove_address is None:
                return pair
            if not pair.legacy and db.execute("SELECT 1 FROM mesh_profile WHERE discovery=1").fetchone():
                networks = db.execute("SELECT network FROM peer_network WHERE node_id=?", (node_id,))
                if any(ip_address(ip) in ip_network(row["network"]) for row in networks):
                    return pair
            if (self.grove_endpoints is not None and not pair.legacy
                    and not db.execute('SELECT 1 FROM peer_network WHERE node_id=?', (node_id,)).fetchone()):
                trust = mesh_transport_members(db, self.local_id)
                origin = trust.origins.get(node_id) if trust and (trust.mobile or pair.fixed_source_ip is None) else None
                if grove_address is not None and origin is not None:
                    if isinstance(grove_address, GroveIngress):
                        return pair if grove_address == GroveIngress(trust.realm_id, origin) else None
                    if isinstance(grove_address, GroveLan):
                        return pair if (trust.mobile and grove_address.realm_id == trust.realm_id
                                        and grove_address.member_origin == origin and grove_address.endpoint[0] == ip) else None
                    binding = self.grove_endpoints.connection_address(origin, pair)
                    if binding is not None and grove_address == (trust.realm_id, *binding):
                        return pair
        return None

    def read_members(self):
        with self.state.connect() as db:
            db.execute("BEGIN")
            pairs = members(db)
            registered = {row[0] for row in db.execute('SELECT node_id FROM grove_member WHERE enabled=1')}
            inactive = inactive_grove_members(db)
            for node, pair in pairs.items():
                if (pair.ingress_only and node not in registered) or (not pair.legacy and node in inactive):
                    pairs[node] = replace(pair, enabled=False)
            quarantines = quarantine_entries(db)
            for node in pairs.keys() & quarantines.keys():
                pairs[node] = replace(pairs[node], enabled=False)
            profile = public_config(db)
            if profile is not None:
                allowed = member_set(db, profile["mesh_id"])
                if allowed is not None:
                    pairs = {key: pair if key in allowed else replace(pair, enabled=False) for key, pair in pairs.items()}
            trust = mesh_transport_members(db, self.local_id) if self.grove_endpoints is not None else None
            explicit_networks = {row['node_id'] for row in db.execute('SELECT DISTINCT node_id FROM peer_network')} if trust else set()
            # Older enrollments stored the NAT source as a fixed neighbor.
            # Keep it for dialing, but don't require a member to dial *from* it.
            automatic = {node for node, pair in pairs.items() if trust and node in trust.origins and pair.enabled
                         and not pair.legacy and (trust.mobile or pair.fixed_source_ip is None) and node not in explicit_networks}
            self.manual_address = bool(automatic and manual_listener(db, pairs[next(iter(automatic))].bind_ip))
            return pairs, *network_view(db, pairs), bool(profile and profile["forwarding"]), trust, automatic, quarantines

    def admit(self, pairs: dict[str, Pair], validated: dict[str, tuple[Pair, float]]) -> dict[str, Pair]:
        now = time.time()
        admitted = {}
        for node_id, pair in pairs.items():
            if not pair.enabled or (pair.source_ip is None and node_id not in self.networks and node_id not in self.automatic_members):
                continue
            cached = validated.get(node_id)
            if cached is None or cached[0] != pair or cached[0].bind_ip != pair.bind_ip or now >= cached[1]:
                try:
                    deadline = pair.validate(self.local_id)
                except ValueError as exc:
                    self.states[node_id] = {"status": "error", "detail": str(exc)}
                    continue
                validated[node_id] = (pair, deadline)
            admitted[node_id] = pair
        return admitted

    async def refresh_lan(self, trust, pairs, extra, server_tls, inbound):
        now = asyncio.get_running_loop().time()
        if now >= self.lan.refresh_at:
            interfaces, preferred = await asyncio.to_thread(self.lan.refresh)
            self.lan.configure(interfaces, now, preferred)
            # A dial may have won the race with a new adapter's first snapshot.
            # Keep the authenticated connection and its existing route bindings.
            for link in self.neighbors.values():
                if not link.lan and link.local_ip and on_link(link.address, self.lan.interfaces, link.local_ip):
                    link.lan = True
        directory = self.grove_endpoints
        if directory is None:
            return
        listeners = ()
        # Only automatic private profiles can accept on additional LANs.
        # Never bind wildcard, advertise a failed bind, or broaden a manual listener.
        sample = next(iter(pairs.values()), None)
        if (sample and self.listening and trust and trust.mobile and self.automatic_members
                and (self.listener_address, self.listener_port) == (sample.bind_ip, sample.listen_port)):
            listeners = ((sample.bind_ip, sample.listen_port),)
            if not self.manual_address and sample.bind_ip in self.lan.addresses():
                for ip in self.lan.sources(sample.bind_ip):
                    endpoint = ip, sample.listen_port
                    if ip == sample.bind_ip:
                        continue
                    if endpoint not in extra:
                        try:
                            sock = self._open_listener(*endpoint)
                        except OSError:
                            continue
                        task = asyncio.create_task(self.listen(sock, server_tls, inbound))
                        task.add_done_callback(lambda _, bound=sock: bound.close())
                        extra[endpoint] = task
                    if self.lan.interfaces[ip] == self.lan.interfaces[sample.bind_ip]:
                        # Keep the original listener open, but advertise the route
                        # actually selected for this LAN only after bind succeeds.
                        listeners = (endpoint, *listeners[1:])
                    else:
                        listeners += (endpoint,)
        await self.stop_tasks([extra.pop(key) for key in list(extra) if key not in listeners or extra[key].done()])
        self.extra_listeners = frozenset(extra)
        self.lan.tick(directory, pairs, self.automatic_members, listeners, now)

    async def monitor(self) -> None:
        listener = None
        inbound: set[asyncio.Task] = set()
        dialers: dict[str, asyncio.Task] = {}
        extra: dict[Endpoint, asyncio.Task] = {}
        upgrades: dict[str, asyncio.Task] = {}
        next_upgrade: dict[str, float] = {}

        def adopted(node):
            # The upgrade worker now owns a long-lived authenticated session.
            # Track it for shutdown without blocking the next NIC change.
            task = upgrades.pop(node, None)
            if task:
                inbound.add(task)
                task.add_done_callback(inbound.discard)

        settings = None
        contexts = None
        validated: dict[str, tuple[Pair, float]] = {}
        last_dial_endpoints: dict[str, tuple[Endpoint, ...]] = {}
        published = None
        try:
            while True:
                error = None
                self._discard_listener(expired_only=True)
                try:
                    (pairs, self.discovery_enabled, self.networks, self.endpoints, self.forwarding_enabled,
                     trust, self.automatic_members, self.quarantines) = await asyncio.to_thread(self.read_members)
                except (StateError, sqlite3.Error, OSError, ValueError) as exc:
                    pairs = {}
                    self.discovery_enabled, self.networks, self.endpoints = False, {}, {}
                    self.forwarding_enabled = False
                    trust, self.automatic_members = None, set()
                    self.quarantines = {}
                    error = error_message(exc)
                retry_addresses: set[str] = set()
                if trust and trust.mobile:
                    self.use_system_egress = True
                if self.grove_endpoints is not None:
                    self.grove_endpoints.interfaces = self.lan.interfaces or None
                    candidates = self.grove_endpoints.update(trust, pairs)
                    await self.refresh_lan(trust, pairs, extra, contexts[0] if contexts else None, inbound)
                    for node in last_dial_endpoints.keys() - self.automatic_members:
                        last_dial_endpoints.pop(node)
                    for node in self.automatic_members:
                        endpoints = candidates.get(node, ())
                        lan = self.lan.endpoint(node)
                        if lan is not None:
                            endpoints = (lan,) + tuple(e for e in endpoints if e != lan)
                        self.endpoints[node] = endpoints
                        previous_endpoints = last_dial_endpoints.get(node)
                        if previous_endpoints is not None and previous_endpoints != endpoints and node not in self.neighbors:
                            retry_addresses.add(node)
                        last_dial_endpoints[node] = endpoints
                changed = {key for key in self.pairs.keys() | pairs.keys() if self.pairs.get(key) != pairs.get(key)}
                for key in changed:
                    self.states.pop(key, None)
                    validated.pop(key, None)
                    if key not in pairs:
                        self.established.pop(key, None)
                self.pairs = pairs
                admitted = self.admit(pairs, validated)
                sample = next(iter(admitted.values()), None)
                new_settings = (sample.bind_ip, sample.listen_port, sample.ca_pem, sample.local_pem) if sample else None
                if settings != new_settings or listener and listener.done():
                    await self.stop_tasks(list(extra.values()))
                    extra.clear()
                    self.extra_listeners = frozenset()
                # Replacing just the accept socket must not tear down the RPC
                # that requested the change or the links advertising the new port.
                if (settings and new_settings and settings[:2] != new_settings[:2]
                        and settings[2:] == new_settings[2:]
                        and listener and not listener.done()):
                    await self.stop_tasks([listener])
                    listener = None
                    self.listening = False
                    self.listener_port = None
                    settings = new_settings
                elif settings != new_settings or (listener and listener.done()):
                    self.admitted = {}
                    self.listening = False
                    self.listener_port = None
                    await self.stop_tasks([*dialers.values(), *([listener] if listener else [])])
                    await self.stop_tasks(list(inbound))
                    dialers.clear()
                    listener = None
                    contexts = None
                    settings = new_settings
                previous = self.admitted
                self.admitted = admitted
                replaced = {key for key in previous if previous[key] != admitted.get(key)}
                for key in list(self.egress.paths):
                    if key in replaced or key not in admitted or key not in self.automatic_members or self.manual_address:
                        self.egress.configure(key, None, self.lan)
                for key, link in self.neighbors.items():
                    if not self.neighbor_address_current(link):
                        replaced.add(key)
                        if key in self.automatic_members:
                            retry_addresses.add(key)
                for key in replaced:
                    neighbor = self.neighbors.get(key)
                    if neighbor:
                        self.close_neighbor(neighbor, 'Peer admission changed')
                    if key not in admitted:
                        self.states.pop(key, None)
                await self.stop_tasks([upgrades.pop(key) for key in list(upgrades)
                                       if key in replaced or upgrades[key].done() or key not in admitted])
                await self.stop_tasks([dialers.pop(key) for key in replaced | retry_addresses if key in dialers])
                if self.scheduler:
                    for node in retry_addresses & admitted.keys():
                        self.scheduler.reset_dial_backoff(node)
                    self.scheduler.step()
                self.listener_error = error
                outbound_only = False
                if settings and listener is None:
                    try:
                        if contexts is None:
                            contexts = await asyncio.to_thread(self.contexts, sample)
                        sock = self._take_listener(sample) or self.bind_listener(sample)
                    except (ValueError, OSError, StateError) as exc:
                        self.listener_error = error_message(exc)
                        missing = isinstance(exc, OSError) and (
                            exc.errno == errno.EADDRNOTAVAIL or getattr(exc, 'winerror', None) == 10049)
                        self.unavailable_bind_ip = sample.bind_ip if missing else None
                        # DHCP can remove the old listener before the new address
                        # is known. The OS may already have a working egress route.
                        outbound_only = self.use_system_egress and isinstance(exc, OSError) and (
                            missing or exc.errno in (errno.ENETDOWN, errno.ENODEV)
                            or getattr(exc, 'winerror', None) == 10050)
                    else:
                        self.unavailable_bind_ip = None
                        listener = asyncio.create_task(self.listen(sock, contexts[0], inbound))
                        listener.add_done_callback(lambda _, bound=sock: bound.close())
                        self.listening = True
                        self.listener_address = sample.bind_ip
                        self.listener_port = sample.listen_port
                if contexts and (listener or outbound_only):
                    for key in [key for key, task in dialers.items() if task.done()]:
                        await self.stop_tasks([dialers.pop(key)])
                    for key, pair in admitted.items():
                        dialer = (self.dial_enabled and (not pair.legacy or self.local_id < key)
                                  and (not pair.ingress_only or self.split_dial(key) and self.dial_targets(pair)
                                       or pair.source_observed and self.lan.endpoint(key)))
                        # Authenticate the replacement before retiring the public link.
                        link = self.neighbors.get(key)
                        now = asyncio.get_running_loop().time()
                        if dialer and link and link.lan:
                            move = self.compare_egress(pair, link, contexts[1], now)
                            if (move and key not in upgrades and now >= next_upgrade.get(key, 0)
                                    and self.handshakes < HANDSHAKES and self.outbound_handshakes < DIRECTION_HANDSHAKES):
                                next_upgrade[key] = now + 15 + randbelow(10)
                                upgrades[key] = asyncio.create_task(self.dial(pair, contexts[1], upgrade=True,
                                                                              move=move, adopted=adopted))
                        if (dialer and link and not link.lan and key not in upgrades and not session_busy(link.session)
                                and self.lan.endpoint(key) and now >= next_upgrade.get(key, 0)
                                and self.handshakes < HANDSHAKES and self.outbound_handshakes < DIRECTION_HANDSHAKES):
                            next_upgrade[key] = now + 30
                            upgrades[key] = asyncio.create_task(self.dial(pair, contexts[1], upgrade=True, adopted=adopted))
                        self.states.setdefault(key, {"status": "connecting" if dialer else "listening"})
                        if dialer and key not in dialers:
                            dialers[key] = asyncio.create_task(self.dial(pair, contexts[1]))
                status = {**self.status, "neighbors": self.statuses()}
                if self.grove_endpoints is not None:
                    status['lan_discovery'] = {'listening': self.lan.sock is not None, 'error': self.lan.last_error,
                                               'peers': len(self.lan.records), 'listeners': list(extra)}
                if self.routing_status is not None:
                    status["routing"] = self.routing_status()
                if published != status:
                    try:
                        self.publish(status)
                    except OSError:
                        logger.exception("Cannot write Peer diagnostics")
                    else:
                        published = status
                await asyncio.sleep(1)
        finally:
            self.admitted = {}
            self.listening = False
            self.listener_port = None
            self._discard_listener()
            self.lan.close()
            self.extra_listeners = frozenset()
            await self.stop_tasks([*self.egress.tasks.values(), *extra.values(), *upgrades.values(),
                                   *dialers.values(), *([listener] if listener else [])])
            await self.stop_tasks(list(inbound))

    @staticmethod
    async def stop_tasks(tasks: list[asyncio.Task]) -> None:
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def contexts(self, pair: Pair):
        key = self.state.signing_key()
        return (tls_context(key, pair.ca_pem, pair.local_pem, self.state.directory, server=True),
                tls_context(key, pair.ca_pem, pair.local_pem, self.state.directory, server=False))

    @asynccontextmanager
    async def running(self):
        await asyncio.to_thread(enable_default_forwarding, self.state)
        task = asyncio.create_task(self.monitor())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            with suppress(OSError):
                self.runtime_path.unlink(missing_ok=True)

    async def call(self, method: str, params: dict, *, node_id: str | None = None) -> dict:
        connection = self.connection if node_id is None else self.connection_for(node_id)
        if connection is None:
            raise PeerError("OFFLINE", "Peer is offline")
        return await connection.call(method, params)

    def hello_capabilities(self, pair: Pair, purpose=lan_egress.CAPABILITY) -> list[str]:
        capabilities = list(RPC_CAPABILITIES)
        if pair.legacy:
            capabilities.extend(LEGACY_OPERATION_CAPABILITIES)
            return capabilities
        # Mesh peers use mesh.v2 for the baseline operation RPCs. Omit the
        # legacy announcements to leave room for optional handshake features.
        capabilities.extend((MESH_CAPABILITY, PEX_METHOD, 'grove.login.verifiers', 'grove.login.verifiers.v2',
                             'grove.login.continuity.get'))
        if self.control_handler is not None:
            capabilities.append(ROUTING_CAPABILITY)
            if self.relay_enabled:
                capabilities.append(RELAY_CAPABILITY)
                if self.adaptive:
                    capabilities.extend((MULTIPATH_CAPABILITY, OBSERVE_METHOD, DIAL_CAPABILITY))
        if len(capabilities) >= 16:
            capabilities.remove('service.logs')  # Already implied by mesh.v2.
        capabilities.append(purpose)
        return capabilities

    async def authenticate(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                           expected: Pair | None, dialed_endpoint: Endpoint | None, *, purpose=lan_egress.CAPABILITY
                           ) -> tuple[Pair, str, str, frozenset[str], GroveAddress | None]:
        tls = writer.get_extra_info("ssl_object")
        leaf = x509.load_der_x509_certificate(tls.getpeercert(binary_form=True))
        peer_id = node_id(leaf.public_key())
        pair = self.admitted.get(peer_id)
        address = str(ip_address(writer.get_extra_info("peername")[0]))
        if (pair is None or (expected is not None and pair != expected) or tls.version() != "TLSv1.3"
                or tls.session_reused or fingerprint(leaf) != pair.fingerprint
                or not self.address_allowed(pair, address)
                or (expected is None and pair.legacy and self.local_id < peer_id)):
            raise ProtocolError("TLS peer identity or certificate fingerprint mismatch")
        inbound = expected is None
        grove_address = self.grove_address(pair, inbound=inbound, endpoint=dialed_endpoint)
        if peer_id in self.automatic_members and not self.automatic_address_allowed(pair, address, dialed_endpoint, grove_address):
            raise ProtocolError("Peer address is outside the current Grove advertisement")
        own_session = token_hex(16)
        capabilities = self.hello_capabilities(pair, purpose)
        async with asyncio.timeout(DEADLINE):
            writer.write(encode({
                "type": "hello", "protocol_version": 1, "mesh_id": pair.mesh_id, "node_id": self.local_id,
                "session_id": own_session, "capabilities": capabilities,
            }))
            await writer.drain()
            hello, _ = await receive(reader)
            if hello["type"] != "hello" or hello["mesh_id"] != pair.mesh_id or hello["node_id"] != pair.node_id:
                raise ProtocolError("Peer HELLO does not match the configured identity")
            if not pair.legacy and MESH_CAPABILITY not in hello["capabilities"]:
                raise ProtocolError("Peer did not negotiate Mesh capabilities")
            if (await asyncio.to_thread(self.read_neighbor, peer_id, address, grove_address) != pair
                    or self.admitted.get(peer_id) != pair
                    or not self.address_allowed(pair, address)
                    or grove_address != self.grove_address(pair, inbound=inbound, endpoint=dialed_endpoint)
                    or (peer_id in self.automatic_members and not self.automatic_address_allowed(pair, address, dialed_endpoint, grove_address))):
                raise ProtocolError("Peer pairing changed during authentication")
        return pair, ":".join(sorted((own_session, hello["session_id"]))), address, frozenset(hello["capabilities"]), grove_address

    async def use_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                             expected: Pair | None, release: Callable[[], None],
                             *, started_at: float | None = None, dialed_endpoint: Endpoint | None = None,
                             move=False) -> None:
        purpose = lan_egress.MOVE if move else lan_egress.CAPABILITY
        pair, generation, address, capabilities, grove_address = await self.authenticate(
            reader, writer, expected, dialed_endpoint, purpose=purpose)
        node = pair.node_id
        initiator = self.local_id if expected is not None else node
        rank = (initiator != min(self.local_id, node), generation)
        previous = self.neighbors.get(node)
        same_link = previous is not None and previous.pair == pair and not previous.session.closed and not pair.legacy
        sockname = writer.get_extra_info('sockname') if writer else None
        local_ip = sockname[0] if sockname else None
        lan = bool(local_ip and on_link(address, self.lan.interfaces, local_ip))
        if lan_egress.PROBE in capabilities:
            # Never install a sample as a session, even if the old link died.
            if not expected and lan and same_link and previous.lan and node in self.automatic_members:
                writer.write(b'P')
                await asyncio.wait_for(writer.drain(), DEADLINE)
            release()
            return
        if move or lan_egress.MOVE in capabilities:
            if (move != (expected is not None) or not same_link or not lan or not previous.lan
                    or node not in self.automatic_members or lan_egress.CAPABILITY not in previous.capabilities
                    or move and lan_egress.CAPABILITY not in capabilities
                    or not await self.agree_move(previous, reader, writer)):
                return
            if lan_egress.MOVE in capabilities:
                capabilities = (capabilities - {lan_egress.MOVE}) | {lan_egress.CAPABILITY}
            if path := self.egress.paths.get(node):
                path.hold_until = asyncio.get_running_loop().time() + lan_egress.HOLD
                path.selected, path.wins = local_ip, 0
        elif previous and (pair.legacy or (not previous.lan, previous.rank) <= (not lan, rank)):
            if same_link:
                previous.dialers.add(initiator)
            return
        if previous is None and self.scheduler and not self.scheduler.accept(pair, inbound=expected is None):
            raise ProtocolError('Automatic neighbor trial or protected capacity is occupied')
        if previous is None and len(self.neighbors) >= NEIGHBORS:
            raise ProtocolError("Neighbor capacity reached")
        control = None
        if not pair.legacy and ROUTING_CAPABILITY in capabilities and self.control_handler is not None:
            control = lambda frame: self.control_handler(neighbor, frame)
        session = Session(reader, writer, lambda method, params: self.handle(pair, session, method, params), control=control,
                          relay=control is not None and self.relay_enabled and RELAY_CAPABILITY in capabilities,
                          handshake_started=started_at)
        neighbor = Neighbor(pair, session, generation, rank, initiator, time.time(), address, capabilities, grove_address, dialed_endpoint, lan, local_ip)
        if previous and same_link:
            neighbor.dialers.update(previous.dialers)
        self.neighbors[node] = neighbor
        self.established[node] = self.established.get(node, 0) + 1
        if self.scheduler:
            self.scheduler.bound(neighbor)
        release()
        if previous:
            previous.session.writer.transport.abort()
        logger.info("Peer %s online (%s)", node, generation)
        if self.neighbor_ready is not None:
            self.neighbor_ready(neighbor)
        try:
            await session.run()
        finally:
            if self.neighbors.get(node) is neighbor:
                del self.neighbors[node]
                self.states[node] = {"status": "listening" if expected is None else "reconnecting", **session.link_metrics()}
                if self.scheduler:
                    self.scheduler.lost(neighbor)
            if self.neighbor_lost is not None:
                self.neighbor_lost(neighbor)

    async def handle(self, pair: Pair, session: Session, method: str, params: dict) -> dict:
        if self.connection_for(pair.node_id) is not session:
            raise PeerError("OFFLINE", "Peer session was replaced")
        if method == WAKE_PROFILE_METHOD:
            from .wake import profile
            link = self.neighbors[pair.node_id]
            trust = self.grove_endpoints.members if self.grove_endpoints else None
            if (params or not link.lan or pair.node_id not in self.automatic_members
                    or not trust or not trust.mobile or pair.node_id not in trust.origins
                    or self.admitted.get(pair.node_id) != pair):
                raise PeerError('DENIED', 'Wake profiles require a local Grove link')
            try:
                result = await asyncio.to_thread(profile, link)
            except (OSError, ValueError) as exc:
                raise PeerError('UNAVAILABLE', 'LAN adapter unavailable') from exc
            if self.neighbors.get(pair.node_id) is not link or self.grove_endpoints.members != trust:
                raise PeerError('OFFLINE', 'Peer session changed')
            return result
        return await self.handler(pair, method, params)

    def reserve(self, on_release: Callable[[], None]) -> Callable[[], None]:
        self.handshakes += 1
        self.peak_handshakes = max(self.peak_handshakes, self.handshakes)
        held = True

        def release() -> None:
            nonlocal held
            if held:
                self.handshakes -= 1
                held = False
                on_release()

        return release

    async def accept(self, client: socket.socket, tls, release: Callable[[], None], rejected: Callable[[], None]) -> None:
        reader = asyncio.StreamReader()
        protocol = asyncio.StreamReaderProtocol(reader)
        loop = asyncio.get_running_loop()
        started_at = loop.time()
        writer = None
        established = False

        def authenticated():
            nonlocal established
            established = True
            release()

        try:
            graft = self.graft_transport
            link = None
            if graft and graft.bindings:
                link = await graft.identify(client)
                if link:
                    tls = graft.context(link, True)
            if not link and graft and not self.allowed_source(str(ip_address(client.getpeername()[0]))):
                return
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol, client, ssl=tls, ssl_handshake_timeout=DEADLINE, ssl_shutdown_timeout=1,
            )
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            if link:
                await graft.serve(link, reader, writer, inbound=True, authenticated=authenticated)
            else:
                await self.use_connection(reader, writer, None, authenticated, started_at=started_at)
        except LINK_ERRORS as exc:
            if not established:
                rejected()
            logger.info("Incoming Peer: %s", error_message(exc))
        finally:
            release()
            if writer:
                await close_stream(writer)

    def address_allowed(self, pair: Pair, ip: str) -> bool:
        return (pair.source_ip == ip or pair.node_id in self.automatic_members
                or any(policy.allows(ip) for policy in self.networks.get(pair.node_id, ())))

    def grove_address(self, pair: Pair, *, inbound: bool, endpoint: Endpoint | None = None) -> GroveAddress | None:
        if self.grove_endpoints is None or pair.node_id not in self.automatic_members:
            return None
        trust = self.grove_endpoints.members
        origin = trust.origins.get(pair.node_id) if trust else None
        if origin is None:
            return None
        # A member behind NAT can initiate a session without a reverse dial target.
        if inbound:
            return GroveIngress(trust.realm_id, origin)
        if trust.mobile and endpoint and endpoint == self.lan.endpoint(pair.node_id):
            return GroveLan(trust.realm_id, origin, endpoint)
        if endpoint == (pair.fixed_source_ip, pair.port):
            return None
        binding = self.grove_endpoints.connection_address(origin, pair)
        return (trust.realm_id, *binding) if binding is not None else None

    def automatic_address_allowed(self, pair: Pair, address: str, endpoint: Endpoint | None, grove_address: GroveAddress | None) -> bool:
        if isinstance(grove_address, GroveIngress):
            return endpoint is None
        if endpoint is None:
            return False
        if grove_address is None:
            return address == pair.fixed_source_ip and endpoint == (address, pair.port)
        if isinstance(grove_address, GroveLan):
            return (endpoint == grove_address.endpoint == self.lan.endpoint(pair.node_id)
                    and endpoint[0] == address and on_link(address, self.lan.interfaces))
        _, enrolled, _ = grove_address
        return address == enrolled and endpoint in self.endpoints.get(pair.node_id, ())

    def neighbor_address_current(self, link: Neighbor) -> bool:
        if not self.address_allowed(link.pair, link.address):
            return False
        if link.lan and self.lan.interfaces and not on_link(link.address, self.lan.interfaces, link.local_ip):
            return False
        if isinstance(link.grove_address, GroveLan):
            # The signed hint gates new dials. Missing a beacon never revokes live mTLS.
            trust = self.grove_endpoints.members if self.grove_endpoints else None
            return bool(trust and trust.mobile and link.pair.node_id in self.automatic_members
                        and link.grove_address.realm_id == trust.realm_id
                        and link.grove_address.member_origin == trust.origins.get(link.pair.node_id))
        current = self.grove_address(link.pair, inbound=link.initiator != self.local_id, endpoint=link.dialed_endpoint)
        if link.pair.node_id not in self.automatic_members:
            return link.grove_address is None
        if isinstance(current, GroveLan):
            # A new beacon may describe the existing enrolled connection.
            return current.endpoint == link.dialed_endpoint and current.endpoint[0] == link.address
        return current == link.grove_address and self.automatic_address_allowed(link.pair, link.address, link.dialed_endpoint, current)

    def allowed_source(self, ip: str) -> bool:
        return any(self.address_allowed(pair, ip) and (not pair.legacy or self.local_id > pair.node_id)
                   for pair in self.admitted.values())

    def established_source(self, ip: str) -> bool:
        return (any(pair.fixed_source_ip == ip for pair in self.admitted.values())
                or any(link.address == ip for link in self.neighbors.values()))

    async def listen(self, listener: socket.socket, tls, connections: set[asyncio.Task] | None = None) -> None:
        loop = asyncio.get_running_loop()
        standalone = connections is None
        if standalone:
            connections = set()
        sources: dict[str, bool] = {}
        failures: dict[str, float] = {}

        def done(task: asyncio.Task, client: socket.socket, release: Callable[[], None]) -> None:
            client.close()
            release()
            connections.discard(task)

        try:
            while True:
                client, address = await loop.sock_accept(listener)
                ip = str(ip_address(address[0]))
                established = self.established_source(ip)
                if (ip in sources or len(sources) >= DIRECTION_HANDSHAKES or self.handshakes >= HANDSHAKES
                        or (not established and False in sources.values())
                        or failures.get(ip, 0) > loop.time()
                        or not (self.allowed_source(ip) or self.graft_transport and self.graft_transport.bindings)):
                    client.close()
                    continue
                permit = self.scheduler.incoming(ip) if self.scheduler else lambda: None
                if permit is None:
                    client.close()
                    continue
                sources[ip] = established

                def released(ip=ip, permit=permit):
                    sources.pop(ip, None)
                    permit()

                def rejected(ip=ip):
                    failures.pop(ip, None)
                    if len(failures) >= INBOUND_FAILURE_SOURCES:
                        failures.pop(next(iter(failures)))
                    failures[ip] = loop.time() + INBOUND_FAILURE_DELAY

                release = self.reserve(released)
                task = asyncio.create_task(self.accept(client, tls, release, rejected))
                connections.add(task)
                task.add_done_callback(lambda result, sock=client, slot=release: done(result, sock, slot))
        finally:
            listener.close()
            if standalone:
                await self.stop_tasks(list(connections))

    def split_dial(self, node: str) -> bool:
        return self.scheduler is not None and self.scheduler.split_dial(node)

    def dial_targets(self, pair: Pair) -> tuple[Endpoint, ...]:
        """Approved destinations only. A split reservation never supplies an address."""
        candidates = self.endpoints.get(pair.node_id, ())
        if pair.ingress_only:
            # Voters originally recorded the NAT source of an enrollment as
            # ingress-only. A separate Grove advertisement can supply the
            # reverse direction during rehearsal, never the observed source.
            if not pair.source_observed or pair.node_id not in self.automatic_members:
                return ()
            return candidates
        if pair.fixed_source_ip is not None and pair.port is not None:
            fixed = (pair.fixed_source_ip, pair.port)
            if pair.node_id in self.automatic_members:
                if fixed not in candidates:
                    candidates += (fixed,)
            else:
                candidates = (fixed,) + tuple(item for item in candidates if item != fixed)
        return candidates

    def egress_for(self, pair, address):
        if (not self.use_system_egress or self.manual_address or pair.legacy
                or pair.node_id not in self.automatic_members):
            return None
        return self.egress.configure(pair.node_id, address, self.lan)

    def movable(self, link):
        if (self.neighbors.get(link.pair.node_id) is not link or link.session.closed
                or session_busy(link.session) or self.manual_address
                or asyncio.get_running_loop().time() - link.session.last_workload < 1
                or self.relay_busy and self.relay_busy(link)):
            return False
        if self.scheduler:
            protected = self.scheduler.protections().get(link.pair.node_id, set())
            if protected & {'split_rehearsal', 'recovering'} or 'relay_circuit' in protected and not self.relay_busy:
                return False
        return True

    async def agree_move(self, old, reader, writer):
        # Both ends authenticate the new path first and compare the exact old
        # generation. A failed dial or duplicate must leave the old link intact.
        node = old.pair.node_id
        if node in self.moving or not self.movable(old):
            return False
        self.moving.add(node)
        try:
            async with asyncio.timeout(DEADLINE):
                token = old.generation.encode('ascii')
                writer.write(token)
                await writer.drain()
                if await reader.readexactly(len(token)) != token or not self.movable(old):
                    return False
                writer.write(b'Y')
                await writer.drain()
                return await reader.readexactly(1) == b'Y' and self.neighbors.get(node) is old
        finally:
            self.moving.discard(node)

    def compare_egress(self, pair, link, tls, now):
        targets = [ep for ep in self.dial_targets(pair) if ep[0] == link.address]
        path = self.egress_for(pair, link.address if targets else None)
        if not path or link.local_ip not in path.sources:
            return None
        modern = lan_egress.CAPABILITY in link.capabilities
        # A blocked ICMP path can use infrequent authenticated samples. Reserve
        # normal handshake capacity and never couple a probe to a business RPC.
        blocked = all(not any(ms is not None for ms in row) and len(row) >= 2 for row in path.history.values())
        fallback = modern and (path.using_tls or blocked)
        interval = 30 if path.using_tls or blocked and not modern else lan_egress.INTERVAL
        if now - path.sampled >= interval:
            probe = None
            if fallback:
                if session_busy(link.session) or self.handshakes:
                    return None
                endpoint = link.dialed_endpoint if link.dialed_endpoint in targets else targets[0]
                probe = lambda source: self.measure_mesh(link, endpoint, tls, source)
            self.egress.schedule(pair.node_id, path, link.local_ip, probe)
        source = path.move_to(link.local_ip, now)
        if modern and source and self.movable(link):
            return link.dialed_endpoint if link.dialed_endpoint in targets else targets[0], source
        return None

    async def measure_mesh(self, link, endpoint, tls, source):
        if (self.handshakes or self.neighbors.get(link.pair.node_id) is not link or self.manual_address
                or endpoint not in self.dial_targets(link.pair)
                or not on_link(endpoint[0], self.lan.interfaces, source)):
            raise asyncio.CancelledError
        self.outbound_handshakes += 1

        def released():
            self.outbound_handshakes -= 1

        release = self.reserve(released)
        writer = None
        try:
            start = time.monotonic()
            async with asyncio.timeout(DEADLINE):
                reader, writer = await lan_egress.open_bound(source, *endpoint, server_hostname=link.pair.host,
                                                            ssl=tls, ssl_shutdown_timeout=1)
                await self.authenticate(reader, writer, link.pair, endpoint, purpose=lan_egress.PROBE)
                if await reader.readexactly(1) == b'P':
                    return (time.monotonic() - start) * 1000
        except LINK_ERRORS:
            return None
        finally:
            release()
            if writer:
                await close_stream(writer)

    async def dial(self, pair: Pair, tls, *, upgrade=False, move=None, adopted=None) -> None:
        delay = 1
        attempt = 0
        worker = asyncio.current_task()

        while self.admitted.get(pair.node_id) == pair:
            # Local listener changes preserve authenticated links. A subsequent dial
            # still has to use the latest interface when system egress is disabled.
            pair = self.admitted[pair.node_id]
            rehearsal = self.split_dial(pair.node_id)
            lan = self.lan.endpoint(pair.node_id)
            if move:
                existing = self.neighbors.get(pair.node_id)
                if (not existing or lan_egress.CAPABILITY not in existing.capabilities
                        or move[0] not in self.dial_targets(pair) or not self.movable(existing)
                        or not on_link(move[0][0], self.lan.interfaces, move[1])):
                    return
                candidates = (move[0],)
            elif (pair.ingress_only and not rehearsal) or upgrade:
                if not lan or lan not in self.dial_targets(pair) or upgrade and attempt:
                    return
                candidates = (lan,)
            else:
                candidates = self.dial_targets(pair)
            if (not candidates or (not upgrade and pair.node_id in self.neighbors) or self.handshakes >= HANDSHAKES
                    or self.outbound_handshakes >= DIRECTION_HANDSHAKES):
                await asyncio.sleep(0.5)
                continue
            if not upgrade and self.scheduler and not self.scheduler.allow_dial(pair):
                await asyncio.sleep(.5)
                continue
            address, port = candidates[attempt % len(candidates)]
            path = self.egress_for(pair, address)
            loop = asyncio.get_running_loop()
            if path and not move and loop.time() - path.sampled >= lan_egress.FRESH:
                task = self.egress.schedule(pair.node_id, path, None)
                if task:
                    # No handshake slot is held while comparing local interfaces.
                    await asyncio.wait([task], timeout=lan_egress.TIMEOUT + .05)
                    if (self.admitted.get(pair.node_id) != pair or (address, port) not in self.dial_targets(pair)
                            or self.egress.paths.get(pair.node_id) is not path
                            or (not upgrade and pair.node_id in self.neighbors)
                            or self.handshakes >= HANDSHAKES or self.outbound_handshakes >= DIRECTION_HANDSHAKES):
                        continue
            source = move[1] if move else path.source(loop.time()) if path else None
            attempt += 1
            writer = None
            self.outbound_handshakes += 1

            def released():
                self.outbound_handshakes -= 1

            release = self.reserve(released)
            established = False

            def authenticated() -> None:
                nonlocal established
                established = True
                release()
                if adopted:
                    adopted(pair.node_id)

            try:
                started_at = asyncio.get_running_loop().time()
                timeout = 2 * DEADLINE if rehearsal else DEADLINE
                options = dict(server_hostname=pair.host, ssl=tls, ssl_handshake_timeout=timeout, ssl_shutdown_timeout=1)
                if source:
                    opening = lan_egress.open_bound(source, address, port, **options)
                else:
                    opening = asyncio.open_connection(address, port, **options,
                                                      local_addr=None if self.use_system_egress else (pair.bind_ip, 0))
                reader, writer = await asyncio.wait_for(opening, timeout + 1)
                await self.use_connection(reader, writer, pair, authenticated, started_at=started_at,
                                          dialed_endpoint=(address, port), move=bool(move))
            except LINK_ERRORS as exc:
                if worker.cancelling():
                    raise asyncio.CancelledError from None
                if path and not established:
                    path.failure(source or self.lan.preferred.get(self.lan.interfaces.get(path.sources[0])), loop.time())
                if pair.node_id not in self.neighbors:
                    self.states[pair.node_id] = {"status": "reconnecting", "detail": error_message(exc)}
                logger.info("Outgoing Peer %s: %s", pair.node_id, error_message(exc))
            finally:
                release()
                if writer:
                    await close_stream(writer)
                if self.scheduler and not upgrade and not established and not self.scheduler.fixed(pair):
                    self.scheduler.failed(pair.node_id)
            if upgrade or self.admitted.get(pair.node_id) != pair:
                return
            if established:
                attempt = 0
                delay = 1
            limit = self.scheduler.retry_limit(pair.node_id) if self.scheduler else 30
            pause = min(30, min(limit, delay) * (1 + randbelow(251) / 1000))
            if self.scheduler:
                if await self.scheduler.wait_retry(pair.node_id, pause):
                    delay = 1
                    continue
            else:
                await asyncio.sleep(pause)
            delay = min(limit, delay * 2)

    @contextmanager
    def reserve_listener(self, address: str, port: int):
        """Bind before committing the port. Hand the same socket to monitor()."""
        if (address, port) in self.extra_listeners:
            # This exact socket is already listening. monitor promotes it on commit.
            yield
            return
        with self._pending_lock:
            if self._pending_listener:
                raise PeerError('BUSY', 'Mesh 端口正在切换，请稍后刷新。')
            try:
                sock = self._open_listener(address, port)
            except OSError as error:
                raise PeerError('MESH_PORT_UNAVAILABLE', f'无法监听 TCP {port}，请检查端口占用和监听地址。') from error
            self._pending_listener = (address, port, time.monotonic() + 15, sock)
        try:
            yield
        except BaseException:
            with self._pending_lock:
                if self._pending_listener and self._pending_listener[3] is sock:
                    self._pending_listener = None
                    sock.close()
            raise

    def _discard_listener(self, *, expired_only=False):
        with self._pending_lock:
            pending = self._pending_listener
            if pending and (not expired_only or pending[2] <= time.monotonic()):
                self._pending_listener = None
                pending[3].close()

    def _take_listener(self, pair: Pair) -> socket.socket | None:
        with self._pending_lock:
            pending = self._pending_listener
            if pending and pending[:2] == (pair.bind_ip, pair.listen_port):
                self._pending_listener = None
                return pending[3]
        return None

    @staticmethod
    def bind_listener(pair: Pair) -> socket.socket:
        return PeerManager._open_listener(pair.bind_ip, pair.listen_port)

    @staticmethod
    def _open_listener(address: str, port: int) -> socket.socket:
        family = socket.AF_INET if ip_address(address).version == 4 else socket.AF_INET6
        listener = socket.socket(family)
        try:
            option = socket.SO_EXCLUSIVEADDRUSE if os.name == 'nt' else socket.SO_REUSEADDR
            listener.setsockopt(socket.SOL_SOCKET, option, 1)
            listener.bind((address, port))
            listener.listen(NEIGHBORS)
            listener.setblocking(False)
        except OSError:
            listener.close()
            raise
        return listener

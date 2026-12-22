"""Coordinate a Grove update and exchange verified release archives over Mesh."""
import asyncio
from collections import Counter
from collections.abc import Callable
from contextlib import suppress
from hashlib import sha256
import logging
from pathlib import Path
import re
from secrets import token_hex
import sqlite3
from subprocess import SubprocessError
from tempfile import NamedTemporaryFile
import time
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import grove, grove_authorization, seed_packages, update_release as release, update_worker as worker
from .peer.grove_endpoints import GroveMembers, mesh_transport_members, trusted_members
from .peer import quarantine
from .peer.grove_service_admin import admin_revision, parse_identity, require_member, source_grant
from .peer.outbound import account_admin
from .peer.pairing import configured
from .peer.policy import credentials_current, require_pair
from .peer.protocol import PeerError, parse_b64, wire_b64
from .platforms import WINDOWS, secure_private
from .state import StateError, audit


METHOD = 'grove.update.v1'
JOB_TTL = 24 * 60 * 60
GROVE_RETRY_SECONDS = 120
GROUP_VERSION_CHECK_INTERVAL = 30
GROUP_VERSION_CHECK_TIMEOUT = 8
GROUP_BATCH_SIZE = 8
GROUP_DISCONNECT_GRACE = 60
TERMINAL = {'succeeded', 'failed', 'unsupported', 'expired'}
LOG = logging.getLogger(__name__)
IO_ERRORS = (OSError, ValueError, RuntimeError, sqlite3.Error, StateError, SubprocessError)
STATUSES = TERMINAL | {'queued', 'downloading', 'waiting_package', 'waiting_grove', 'installing'}


def blocks_group_start(row: dict) -> bool:
    return row['status'] not in TERMINAL and not (row['status'] == 'queued' and row.get('reason') == 'waiting_node')


def group_for_directory(batch: dict | None, directory: GroveMembers | None) -> dict | None:
    """Project a saved job onto its remaining members without rewriting its receipts."""
    if not batch or not directory:
        return None
    identity = batch.get('identity')
    try:
        revision = parse_identity(identity) if isinstance(identity, list) else grove_authorization.revision(identity)
    except PeerError:
        return None
    if revision[0] != directory.realm_id:
        return None
    nodes = {}
    for node, row in batch['nodes'].items():
        if node not in directory.origins:
            continue
        if 'package_source_node' in row and row['package_source_node'] not in directory.origins:
            row = {key: value for key, value in row.items() if key != 'package_source_node'}
        nodes[node] = row
    return {**batch, 'nodes': nodes} if nodes else None


def group_receipt(batch: dict | None) -> dict:
    if not batch:
        return {'job': None}
    return {key: batch[key] for key in ('job', 'release', 'nodes', 'expires')}


def unreachable_group_row(row: dict, now: int) -> dict:
    if row['status'] == 'queued':
        return {'status': 'queued', 'reason': 'waiting_node'}
    since = row.get('unreachable_since', now)
    if now - since >= GROUP_DISCONNECT_GRACE:
        return {'status': 'queued', 'reason': 'waiting_node'}
    return {**row, 'unreachable_since': since}


class Offer(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)

    job: str = Field(pattern=r'^[a-f0-9]{32}$')
    release: release.Release
    expires: int = Field(gt=0, lt=2**53)
    target: str = Field(pattern=r'^spm1-[a-f0-9]{64}$')
    identity: dict | list


class StartUpdate(BaseModel):
    tag: str = Field(pattern=release.RELEASE_PATTERN, max_length=64)
    commit: str = Field(pattern=r'^[a-f0-9]{40}$')


class UpdateCoordinator:
    method = METHOD

    def __init__(self, state, remote, config, build: dict, host: dict):
        self.state = state
        self.remote = remote
        self.config = config
        self.local_id = remote.local_id
        self.build = build
        self.target = host['target']
        self.schema = host['schema']
        self.root = state.directory / 'grove-updates'
        self.root.mkdir(mode=0o700, exist_ok=True)
        secure_private(self.root, 0o700)
        self.group_path = self.root / 'group.json'
        self.local_path = self.root / 'local.json'
        self.seed_release_path = self.root / 'seed-release.json'
        self.seed_archives_path = self.root / seed_packages.ARCHIVE_INDEX
        self.catalog: release.Release | None = None
        self.github_checked = 0.0
        self.github_catalog: release.Release | None = None
        self.check_task: asyncio.Task | None = None
        self.baseline_task: asyncio.Task | None = None
        self.baseline_checked = 0.0
        self.downloads: dict[str, tuple[asyncio.Task, float]] = {}
        self.seed_downloads: dict[str, asyncio.Task] = {}
        self.seed_readers: Counter[str] = Counter()
        self.served_archives: dict[str, float] = {}
        self.seed_archives: dict[str, tuple[str, int]] = {}
        with suppress(OSError, ValueError, TypeError, AttributeError):
            for digest, entry in (worker.read_record(self.seed_archives_path) or {}).items():
                if (re.fullmatch(release.HASH_PATTERN, digest) and isinstance(entry, list) and len(entry) == 2
                        and entry[0] in release.TARGETS and type(entry[1]) is int):
                    self.seed_archives[digest] = (entry[0], entry[1])
        if cached := self.cached_seed_release():
            for platform, asset in cached.packages.items():
                if self.archive(asset).is_file():
                    self.seed_archives.setdefault(asset.sha256, (platform, cached.sequence))
        self.node_task: asyncio.Task | None = None
        self.node_retry = 0.0
        self.group_version_check_at = 0.0
        self.group_version_cursor = 0

    def group_directory(self, *, history: bool = False) -> GroveMembers | None:
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            if history:
                # An offline member still belongs in the history. Never use
                # this snapshot to authorize a new job or contact a peer.
                return mesh_transport_members(db, self.local_id)
            return trusted_members(db, self.local_id, operational=True)

    def members(self) -> list[str]:
        directory = self.group_directory()
        return sorted(directory.origins) if directory else []

    def identity(self, actor) -> list:
        with self.state.connect() as db:
            trust = trusted_members(db, self.local_id, operational=True)
            if trust is None:
                raise PeerError('UNAVAILABLE', 'The Grove member directory is not current')
            account = account_admin(db, actor)
            user = account['grove_user']
            if user is None and db.execute('SELECT 1 FROM grove_realm WHERE is_issuer=1').fetchone():
                user = grove.user_id(trust.realm_id, actor.account_id)
            if user is None or account['mfa_at'] is None or account['mfa_at'] > int(time.time()):
                raise PeerError('DENIED', 'Sign in with a verified Grove administrator account')
            return admin_revision(db, trust.realm_id, user)

    async def verify_source(self, offer: Offer, pair=None, source: str | None = None, *, accepted_at=None) -> list:
        def check():
            with self.state.connect(read_only=True) as db:
                db.execute('BEGIN')
                peer = pair
                if peer is None and source is not None and source != self.local_id:
                    peer = configured(db, source)
                    if peer is None:
                        raise PeerError('DENIED', 'The update origin is no longer paired')
                if peer is not None:
                    require_pair(db, peer)
                    if peer.legacy or not credentials_current(peer) or quarantine.contains(db, peer.node_id):
                        raise PeerError('DENIED', 'The update origin requires a current Grove Mesh pairing')
                trust = trusted_members(db, self.local_id, operational=True)
                if trust is None:
                    raise PeerError('GROVE_DIRECTORY_PENDING', 'Waiting for a current Grove directory')
                if peer is not None and peer.node_id not in trust.origins:
                    raise PeerError('DENIED', 'The update origin is outside this Grove')
                return grove_authorization.verify(db, offer.identity, peer.node_id if peer else self.local_id,
                                                  'updates', at=accepted_at)
        try:
            return await self.remote.work(check, rpc=pair is not None)
        except PeerError as error:
            if error.code == 'GROVE_DIRECTORY_PENDING':
                await self.remote.request_grove_sync()
            raise

    @staticmethod
    def authorization_result(error: PeerError) -> dict | None:
        if error.code == grove_authorization.ERROR:
            return {'status': 'failed', 'reason': 'user_authorization_required'}
        if error.code == 'GROVE_DIRECTORY_PENDING':
            return {'status': 'waiting_grove', 'reason': 'grove_sync_pending'}
        if error.code == 'DENIED':
            if str(error) == 'Service setup requires an active Grove Mesh peer':
                return {'status': 'waiting_grove', 'reason': 'legacy_peer_unverified'}
            return {'status': 'failed', 'reason': 'authorization_denied'}
        if error.code == 'GROVE_REVISION_CHANGED':
            return {'status': 'failed', 'reason': 'authorization_changed'}
        if error.code == 'CONFLICT':
            if str(error) == 'Grove account permissions changed. Retry after the identity directory synchronizes':
                return {'status': 'waiting_grove', 'reason': 'legacy_revision_mismatch'}
            return {'status': 'failed', 'reason': 'update_conflict'}
        return None

    def audit_event(self, actor: str, source: str, event: str, job: str) -> None:
        with self.state.connect(write=True) as db:
            audit(db, actor, source, 'grove.update.' + event, job)

    async def check_github(self) -> None:
        try:
            self.github_catalog = await asyncio.to_thread(release.latest_release)
        except (*IO_ERRORS, KeyError, TypeError) as error:
            LOG.debug('Could not check GitHub Releases: %s', type(error).__name__)
            self.github_catalog = None
        finally:
            self.github_checked = time.monotonic()

    def check_in_background(self, *, refresh: bool = False) -> asyncio.Task | None:
        if self.check_task is not None and not self.check_task.done():
            return self.check_task
        if not refresh and self.github_checked and time.monotonic() - self.github_checked < 45:
            return None
        self.check_task = asyncio.create_task(self.check_github())
        return self.check_task

    async def discover_release(self, *, refresh: bool = False) -> tuple[release.Release | None, str | None]:
        task = self.check_in_background(refresh=refresh)
        if task is not None:
            await asyncio.shield(task)
        if self.github_catalog is not None:
            return self.github_catalog, 'github'
        return await self.discover_peer_release(refresh=refresh)

    async def discover_peer_release(self, *, refresh: bool) -> tuple[release.Release | None, str | None]:
        peers = [node for node in await self.remote.work(self.members) if node != self.local_id]
        available: dict[str, release.Release] = {}
        slots = asyncio.Semaphore(8)

        async def check(node: str) -> None:
            params = {'action': 'catalog', 'refresh': True} if refresh else {'action': 'catalog'}
            while True:
                async with slots:
                    response = await self.ask(node, params)
                if not response:
                    return
                if response.get('release'):
                    with suppress(ValidationError):
                        catalog = release.Release.model_validate(response['release'])
                        if node not in available or catalog.sequence > available[node].sequence:
                            available[node] = catalog
                if not response.get('pending'):
                    return
                params = {'action': 'catalog'}
                await asyncio.sleep(2)

        # Keep valid replies even when a slow peer exceeds the discovery deadline.
        with suppress(TimeoutError):
            async with asyncio.timeout(35):
                await asyncio.gather(*(check(node) for node in peers))
        node = max(available, key=lambda peer: (available[peer].sequence, peer), default=None)
        return (available[node], node) if node is not None else (None, None)

    async def find_release(self) -> dict:
        catalog, source = await self.discover_release(refresh=True)
        cached = self.latest_cached_release()
        if cached is not None and (catalog is None or cached.sequence > catalog.sequence):
            catalog, source = cached, 'cache'
        self.catalog = catalog
        return {'release': self.catalog.model_dump(), 'source': source} if self.catalog is not None else {'release': None}

    def latest_cached_release(self) -> release.Release | None:
        candidates = (self.catalog, self.cached_seed_release(), self.cached_group_release())
        return max((item for item in candidates if item is not None), key=lambda item: item.sequence, default=None)

    def cached_seed_release(self) -> release.Release | None:
        with suppress(OSError, ValueError, TypeError):
            cached = worker.read_record(self.seed_release_path)
            if cached is not None:
                return release.Release.model_validate(cached)
        return None

    async def seed_package(self, target: str) -> seed_packages.SeedArchive:
        if target not in release.TARGETS:
            raise PeerError('SEED_SYSTEM', 'No native deployment package supports this platform')
        catalog, _ = await self.discover_release()
        cached = self.cached_seed_release()
        if cached is not None and cached.database_schema == self.schema and (
                catalog is None or catalog.database_schema != self.schema or cached.sequence > catalog.sequence):
            catalog = cached
        if catalog is None or catalog.database_schema != self.schema:
            raise PeerError('SEED_PACKAGE_RELEASE', 'No compatible signed deployment release is available')
        asset = catalog.packages[target]
        digest = asset.sha256
        task = self.seed_downloads.get(digest)
        if task is None:
            task = asyncio.create_task(self.download_for_seed(asset))
            self.seed_downloads[digest] = task
            task.add_done_callback(lambda done: self.finish_seed_download(digest, done))
        self.seed_readers[digest] += 1
        try:
            if not await asyncio.shield(task):
                raise PeerError('SEED_PACKAGE_FETCH', 'Could not fetch a verified deployment archive from GitHub or another Grove member')
            package = await asyncio.to_thread(seed_packages.retain, self.state, self.archive(asset), catalog, target)
            with suppress(OSError):
                previous = self.cached_seed_release()
                if previous is None or previous.sequence < catalog.sequence:
                    worker.write_record(self.seed_release_path, catalog.model_dump())
                self.seed_archives[digest] = (target, catalog.sequence)
                worker.write_record(self.seed_archives_path, self.seed_archives)
                self.prune_seed_archives(self.protected_archives())
                await asyncio.to_thread(seed_packages.prune_local, self.state, target, signed=True)
            return package
        except OSError as error:
            raise PeerError('SEED_PACKAGE_FETCH', 'Could not cache the verified deployment archive') from error
        finally:
            self.seed_readers[digest] -= 1
            if not self.seed_readers[digest]:
                del self.seed_readers[digest]

    async def download_for_seed(self, asset: release.Asset) -> bool:
        try:
            async with asyncio.timeout(600):
                return await self.acquire(asset, wait_for_sources=True)
        except (PeerError, *IO_ERRORS):
            return False

    def finish_seed_download(self, digest: str, task: asyncio.Task) -> None:
        if self.seed_downloads.get(digest) is task:
            self.seed_downloads.pop(digest)
        if not task.cancelled():
            task.exception()

    async def ask(self, node: str, params: dict) -> dict | None:
        try:
            return await self.remote.call(node, METHOD, params, diagnostic=True)
        except PeerError as error:
            if params == {'action': 'catalog', 'refresh': True} and error.code == 'INVALID_REQUEST':
                return await self.ask(node, {'action': 'catalog'})
            if error.code == 'UNSUPPORTED_METHOD':
                return {'status': 'unsupported', 'reason': 'updater_missing'}
            if params['action'] == 'offer':
                if error.code == 'INVALID_REQUEST' and isinstance(params['intent']['identity'], dict):
                    catalog = await self.ask(node, {'action': 'catalog'})
                    if catalog is not None and 'release' in catalog and not catalog.get('user_authorization'):
                        return {'status': 'unsupported', 'reason': 'upgrade_from_older_panel'}
                if (result := self.authorization_result(error)) is not None:
                    return result
            LOG.debug('Grove update RPC %s deferred for %s: %s', params['action'], node, error.code)
            return None

    async def start(self, intent: StartUpdate, actor) -> dict:
        identity = await self.remote.work(source_grant, self.state, self.local_id, None, actor, 'updates')
        realm_id, user_id = grove_authorization.revision(identity)[:2]
        candidate = self.catalog
        if candidate is None or (candidate.tag, candidate.commit) != (intent.tag, intent.commit):
            raise PeerError('CONFLICT', 'Check for an update again before starting')
        if set(candidate.packages) != set(release.TARGETS):
            raise PeerError('UNAVAILABLE', 'Release does not contain all supported platforms')
        rolling = await self.remote.work(grove_authorization.rolling_update_proof, self.state, actor, self.local_id)
        directory = await self.remote.work(self.group_directory)
        if not directory or directory.realm_id != realm_id or not directory.origins:
            raise PeerError('UNAVAILABLE', 'The Grove member directory is not current')
        current = group_for_directory(worker.read_record(self.group_path), directory)
        now = int(time.time())
        if current and current['expires'] > now and any(blocks_group_start(row) for row in current['nodes'].values()):
            if current['release'] == candidate.model_dump():
                return group_receipt(current)
            raise PeerError('CONFLICT', 'A Grove update is already in progress')
        job = token_hex(16)
        batch = {'job': job, 'release': candidate.model_dump(), 'identity': identity,
                 'expires': now + JOB_TTL, 'nodes': {node: {'status': 'queued'} for node in sorted(directory.origins)}}
        if rolling:
            batch['rolling_update'] = rolling
            batch['rolling_nodes'] = []
        worker.write_record(self.group_path, batch)
        self.prepare_group_archives(candidate)
        await self.remote.work(self.audit_event, user_id, actor.address, 'started', job)
        return await asyncio.to_thread(self.group_status)

    def read_group(self, *, history: bool = False) -> dict | None:
        batch = worker.read_record(self.group_path)
        if not batch or (not history and all(row['status'] == 'succeeded' for row in batch['nodes'].values())):
            return None
        return group_for_directory(batch, self.group_directory(history=history))

    def group_status(self) -> dict:
        return group_receipt(self.read_group(history=True))

    def local_status(self, offer: Offer, source: str) -> dict | None:
        job = worker.read_record(self.local_path)
        if not job or job['job'] != offer.job:
            return None
        if job['release'] != offer.release.model_dump() or (job['source'], job['source_node']) != (offer.identity, source):
            raise PeerError('CONFLICT', 'Update job ID was reused')
        return {key: job[key] for key in ('status', 'reason', 'source_node', 'package_source_node') if key in job}

    async def accept(self, offer: Offer, pair=None) -> dict:
        if offer.target != self.local_id or set(offer.release.packages) != set(release.TARGETS):
            raise PeerError('INVALID_REQUEST', 'Update is addressed to another node or has an invalid release')
        now = int(time.time())
        if offer.expires > now + JOB_TTL + 120:
            return {'status': 'expired'}
        source = pair.node_id if pair is not None else self.local_id
        if pair is not None:
            await self.remote.work(self.authorize_member, pair, rpc=True)
        if existing := self.local_status(offer, source):
            return existing
        if offer.expires <= now:
            return {'status': 'expired'}
        if self.build['commit'] == offer.release.commit:
            runnable = self.target is not None and await self.remote.work(worker.supported)
            return {'status': 'succeeded', 'reason': 'already_current' if runnable else 'already_current_unmanaged'}
        revision = await self.verify_source(offer, pair)
        runnable = self.target is not None and await self.remote.work(worker.supported)
        if not runnable:
            return {'status': 'unsupported', 'reason': 'native_install_required'}
        if offer.release.database_schema != self.schema:
            return {'status': 'unsupported', 'reason': 'schema_change'}
        previous = worker.read_record(self.local_path)
        if previous and previous['status'] not in TERMINAL:
            return {'status': 'queued', 'reason': 'another_update'}
        allowed = self.newer_than_installed(offer.release, previous)
        if allowed is None:
            self.check_baseline()
            return {'status': 'waiting_grove', 'reason': 'installed_release_unknown'}
        if not allowed:
            return {'status': 'unsupported', 'reason': 'older_release'}
        config = {'origin': self.config.origin}
        if WINDOWS:
            config['windows'] = worker.windows_settings(self.config)
        worker.write_record(self.local_path, {'job': offer.job, 'release': offer.release.model_dump(), 'source': offer.identity,
                                             'source_node': source, 'actor': revision[1], 'accepted_at': now,
                                             'expires': offer.expires, 'node': self.local_id, 'target': self.target,
                                             'previous': self.build['commit'], 'config': config, 'status': 'queued'})
        await self.remote.work(self.audit_event, revision[1], source, 'accepted', offer.job)
        return {'status': 'queued'}

    def signed_record(self, path):
        with suppress(*IO_ERRORS, KeyError, TypeError):
            data = worker.read_record(path)
            if data is not None:
                return release.Release.model_validate(data)

    def release_for_commit(self, commit, previous=None):
        candidates = [self.catalog, self.github_catalog, self.cached_seed_release(),
                      self.cached_group_release(), self.signed_record(self.root / worker.INSTALLED_RELEASE)]
        if previous and previous['status'] == 'succeeded':
            with suppress(ValidationError, KeyError):
                candidates.append(release.Release.model_validate(previous['release']))
        return max((item for item in candidates if item is not None and item.commit == commit),
                   key=lambda item: item.sequence, default=None)

    def newer_than_installed(self, candidate, previous=None) -> bool | None:
        current = self.build['commit']
        if candidate.commit == current:
            return True
        version = self.build.get('version')
        higher_version = False
        if isinstance(version, str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', version):
            installed_version = tuple(map(int, version.split('.')))
            candidate_version = tuple(map(int, candidate.version.split('.')))
            if candidate_version < installed_version:
                return False
            higher_version = candidate_version > installed_version
        baseline = self.release_for_commit(current, previous)
        if baseline is None:
            return True if higher_version else None
        return candidate.sequence > baseline.sequence

    def check_baseline(self):
        if self.baseline_task is not None and not self.baseline_task.done():
            return
        if self.baseline_checked and time.monotonic() - self.baseline_checked < 45:
            return
        self.baseline_task = asyncio.create_task(self.recover_baseline())

    async def recover_baseline(self):
        commit = self.build['commit']
        if not isinstance(commit, str) or not re.fullmatch(r'[a-f0-9]{40}', commit):
            return

        async def ask_peer(node):
            reply = await self.ask(node, {'action': 'release_for_commit', 'commit': commit})
            if reply and reply.get('release') is not None:
                with suppress(ValidationError):
                    signed = release.Release.model_validate(reply['release'])
                    if signed.commit == commit:
                        return signed

        try:
            members = [node for node in await self.remote.work(self.members) if node != self.local_id]
            peers = [asyncio.create_task(ask_peer(node)) for node in members[:8]]
            try:
                async with asyncio.timeout(8):
                    for request in asyncio.as_completed(peers):
                        if baseline := await request:
                            worker.write_record(self.root / worker.INSTALLED_RELEASE, baseline.model_dump())
                            return
            except TimeoutError:
                pass
            finally:
                for request in peers:
                    request.cancel()
                await asyncio.gather(*peers, return_exceptions=True)
            baseline = await asyncio.to_thread(release.latest_release, commit=commit)
            if baseline is not None and baseline.commit == commit:
                worker.write_record(self.root / worker.INSTALLED_RELEASE, baseline.model_dump())
        except (PeerError, *IO_ERRORS, KeyError, TypeError) as error:
            LOG.debug('Could not identify the installed signed release: %s', type(error).__name__)
        finally:
            self.baseline_checked = time.monotonic()

    def archive(self, asset: release.Asset) -> Path:
        return self.root / (asset.sha256 + '.archive')

    def protected_archives(self) -> set[str]:
        now = time.monotonic()
        self.served_archives = {digest: until for digest, until in self.served_archives.items() if until > now}
        protected = self.seed_downloads.keys() | self.seed_readers.keys() | self.served_archives.keys()
        protected.update(digest for digest, (task, until) in self.downloads.items() if not task.done() or until > now)
        local = worker.read_record(self.local_path)
        if local and local['status'] not in TERMINAL:
            protected.update(asset['sha256'] for asset in local['release']['packages'].values())
        group = worker.read_record(self.group_path)
        if group and group['expires'] > time.time() and any(row['status'] not in TERMINAL for row in group['nodes'].values()):
            protected.update(asset['sha256'] for asset in group['release']['packages'].values())
        return protected

    def prune_seed_archives(self, protected: set[str]) -> dict[str, tuple[int, str]]:
        latest: dict[str, tuple[int, str]] = {}
        missing = []
        for digest, (platform, sequence) in self.seed_archives.items():
            if not (self.root / (digest + '.archive')).is_file():
                missing.append(digest)
                continue
            latest[platform] = max(latest.get(platform, (0, '')), (sequence, digest))
        keep = {digest for _, digest in latest.values()}
        for digest in self.seed_archives.keys() - keep - protected - set(missing):
            try:
                (self.root / (digest + '.archive')).unlink(missing_ok=True)
            except OSError:
                continue
            missing.append(digest)
        if missing:
            for digest in missing:
                self.seed_archives.pop(digest, None)
            worker.write_record(self.seed_archives_path, self.seed_archives)
        return latest

    def cleanup_cache(self) -> dict[str, tuple[int, str]]:
        protected = self.protected_archives()
        current = self.prune_seed_archives(protected)
        protected.update(digest for _, digest in current.values())
        # Rollback uses the extracted installation. Keep downloads for the
        # latest known release and active transfers, not six arbitrary files.
        known = (self.latest_cached_release(), self.signed_record(self.root / worker.INSTALLED_RELEASE))
        latest = max((item for item in known if item), key=lambda item: item.sequence, default=None)
        if latest:
            protected.update(asset.sha256 for asset in latest.packages.values())
            for file in self.root.glob('*.archive'):
                if (re.fullmatch(release.HASH_PATTERN, file.stem) and file.stem not in protected
                        and not file.is_symlink() and file.is_file()):
                    with suppress(OSError):
                        file.unlink(missing_ok=True)
        return current

    async def from_github(self, asset: release.Asset) -> bool:
        try:
            await asyncio.to_thread(release.download, asset, self.archive(asset))
            return True
        except (*IO_ERRORS, KeyError, TypeError):
            return False

    def prepare(self, asset: release.Asset) -> asyncio.Task | None:
        now = time.monotonic()
        for digest, (task, until) in list(self.downloads.items()):
            if task.done() and until < now:
                self.downloads.pop(digest)
        if asset.sha256 in self.downloads:
            return self.downloads[asset.sha256][0]
        if sum(not task.done() for task, _ in self.downloads.values()) >= 3:
            return None
        self.cleanup_cache()
        task = asyncio.create_task(self.from_github(asset))
        self.downloads[asset.sha256] = (task, now + 30)
        return task

    def has_archive(self, asset: release.Asset) -> bool:
        path = self.archive(asset)
        return path.is_file() and path.stat().st_size == asset.size

    def prepare_group_archives(self, catalog: release.Release) -> None:
        for asset in catalog.packages.values():
            if not self.has_archive(asset):
                self.prepare(asset)

    def cached_group_release(self) -> release.Release | None:
        candidates = []
        for path in (self.group_path, self.local_path):
            with suppress(*IO_ERRORS, KeyError, TypeError):
                record = worker.read_record(path)
                if record:
                    candidates.append(release.Release.model_validate(record['release']))
        return max(candidates, key=lambda item: item.sequence, default=None)

    def read_chunk(self, asset: release.Asset, offset: int) -> dict:
        if not self.has_archive(asset):
            raise PeerError('UNAVAILABLE', 'Update package is not cached')
        with self.archive(asset).open('rb') as stream:
            stream.seek(offset)
            return {'data': wire_b64(stream.read(min(release.CHUNK, asset.size - offset)))}

    def authorize_member(self, pair) -> None:
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            require_member(db, self.local_id, pair)

    async def dispatch(self, pair, params: dict) -> dict:
        try:
            action = params.get('action')
            if action == 'offer' and set(params) == {'action', 'intent'}:
                return await self.accept(Offer.model_validate(params['intent']), pair)
            await self.remote.work(self.authorize_member, pair, rpc=True)
            if action == 'catalog' and (set(params) == {'action'}
                    or (set(params) == {'action', 'refresh'} and params['refresh'] is True)):
                pending = self.check_in_background(refresh=params.get('refresh') is True) is not None
                cached = (self.github_catalog, self.cached_seed_release(), self.cached_group_release())
                catalog = max((item for item in cached if item is not None), key=lambda item: item.sequence, default=None)
                return {'pending': pending, 'release': catalog.model_dump() if catalog else None, 'user_authorization': True}
            if action == 'release_for_commit' and set(params) == {'action', 'commit'}:
                commit = params['commit']
                if not isinstance(commit, str) or not re.fullmatch(r'[a-f0-9]{40}', commit):
                    raise ValueError('Invalid build commit')
                previous = worker.read_record(self.local_path)
                signed = self.release_for_commit(commit, previous)
                return {'release': signed.model_dump() if signed is not None else None}
            if action == 'prepare' and set(params) == {'action', 'asset'}:
                asset = release.Asset.model_validate(params['asset'])
                if self.has_archive(asset):
                    self.served_archives[asset.sha256] = time.monotonic() + 30
                    return {'ready': True}
                task = self.prepare(asset)
                return {'ready': False, 'pending': task is not None and not task.done()}
            if action == 'chunk' and set(params) == {'action', 'asset', 'offset'}:
                asset = release.Asset.model_validate(params['asset'])
                offset = params['offset']
                if type(offset) is int and 0 <= offset < asset.size and offset % release.CHUNK == 0:
                    if self.has_archive(asset):
                        self.served_archives[asset.sha256] = time.monotonic() + 30
                    return await self.remote.work(self.read_chunk, asset, offset, rpc=True)
        except (ValueError, OSError) as error:
            raise PeerError('INVALID_REQUEST', 'Invalid request for a Grove update') from error
        raise PeerError('INVALID_REQUEST', 'Unknown Grove update request')

    async def transfer(self, node: str, asset: release.Asset) -> bool:
        with NamedTemporaryFile(dir=self.root, delete=False) as stream:
            intermediate = Path(stream.name)
        try:
            digest = sha256()
            with intermediate.open('wb') as stream:
                for start in range(0, asset.size, 4 * release.CHUNK):
                    offsets = range(start, min(asset.size, start + 4 * release.CHUNK), release.CHUNK)
                    blocks = {}
                    for attempt in range(3):
                        missing = [offset for offset in offsets if offset not in blocks]
                        if not missing:
                            break
                        if attempt:
                            await asyncio.sleep(1)
                        payloads = await asyncio.gather(*(self.ask(node, {'action': 'chunk', 'asset': asset.model_dump(),
                                                                         'offset': offset}) for offset in missing))
                        for offset, payload in zip(missing, payloads, strict=True):
                            if payload and 'data' in payload:
                                block = parse_b64(payload['data'], release.CHUNK)
                                if len(block) == min(release.CHUNK, asset.size - offset):
                                    blocks[offset] = block
                    if len(blocks) != len(offsets):
                        return False
                    for offset in offsets:
                        block = blocks[offset]
                        digest.update(block)
                        stream.write(block)
            if digest.hexdigest() != asset.sha256:
                return False
            intermediate.replace(self.archive(asset))
            return True
        except (OSError, ValueError):
            return False
        finally:
            intermediate.unlink(missing_ok=True)

    async def from_members(self, asset: release.Asset, *, wait_for_sources: bool,
                           on_transfer: Callable[[str | None], None] | None = None) -> bool:
        async def prepare_peer(node):
            response = await self.ask(node, {'action': 'prepare', 'asset': asset.model_dump()})
            return node, response or {}

        while True:
            peers = [node for node in await self.remote.work(self.members) if node != self.local_id]
            pending = False
            for start in range(0, len(peers), 8):
                probes = [asyncio.create_task(prepare_peer(node)) for node in peers[start:start + 8]]
                try:
                    for probe in asyncio.as_completed(probes):
                        node, response = await probe
                        if response.get('ready'):
                            if on_transfer is not None:
                                on_transfer(node)
                            if await self.transfer(node, asset):
                                return True
                            if on_transfer is not None:
                                on_transfer(None)
                        pending = pending or bool(response.get('pending'))
                finally:
                    for probe in probes:
                        probe.cancel()
                    await asyncio.gather(*probes, return_exceptions=True)
            if not wait_for_sources or not pending:
                return False
            await asyncio.sleep(2)

    async def acquire(self, asset: release.Asset, *, wait_for_sources: bool = False,
                      on_transfer: Callable[[str | None], None] | None = None) -> bool:
        if await asyncio.to_thread(release.correct_archive, self.archive(asset), asset):
            return True
        github = self.prepare(asset)
        mesh = asyncio.create_task(self.from_members(asset, wait_for_sources=wait_for_sources, on_transfer=on_transfer))
        pending = {mesh, github} if github is not None else {mesh}
        try:
            while pending:
                done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
                if any(task.result() for task in done):
                    return True
                if mesh in done and github in pending and not wait_for_sources:
                    done, _ = await asyncio.wait({github}, timeout=7)
                    return bool(done and github.result())
            return False
        finally:
            mesh.cancel()
            await asyncio.gather(mesh, return_exceptions=True)

    async def run_node(self, job: dict) -> None:
        candidate = release.Release.model_validate(job['release'])
        offer = Offer(job=job['job'], release=candidate, expires=job['expires'], target=self.local_id, identity=job['source'])

        def report_transfer(node: str | None) -> None:
            if node is None:
                self.write_status(job, 'downloading', reason='checking_package_sources')
            else:
                self.write_status(job, 'downloading', reason='fetching_from_grove', package_source_node=node)

        try:
            if job['expires'] <= int(time.time()):
                self.write_status(job, 'expired')
                return
            if 'accepted_at' not in job or not isinstance(offer.identity, dict):
                self.write_status(job, 'failed', reason='user_authorization_required')
                return
            allowed = self.newer_than_installed(candidate)
            if allowed is None:
                self.check_baseline()
                self.write_status(job, 'waiting_grove', reason='installed_release_unknown')
                self.node_retry = time.monotonic() + 15
                return
            if not allowed:
                self.write_status(job, 'unsupported', reason='older_release')
                return
            self.write_status(job, 'downloading', reason='checking_package_sources')
            if not await self.acquire(candidate.packages[self.target], on_transfer=report_transfer):
                self.write_status(job, 'waiting_package', reason='source_unavailable')
                self.node_retry = time.monotonic() + 15
                return
            await self.verify_source(offer, source=job['source_node'], accepted_at=job['accepted_at'])
            if job['expires'] <= int(time.time()):
                self.write_status(job, 'expired')
                return
            self.write_status(job, 'installing', started_at=int(time.time()))
            await asyncio.to_thread(worker.launch, self.state.directory, job['job'])
        except (PeerError, *IO_ERRORS) as error:
            LOG.warning('Grove update could not start: %s', type(error).__name__)
            if isinstance(error, PeerError) and (result := self.authorization_result(error)) is not None:
                self.write_status(job, **result)
                self.node_retry = time.monotonic() + 15
                return
            status = 'waiting_package' if isinstance(error, PeerError) and error.code in {'BUSY', 'UNAVAILABLE'} else 'failed'
            self.write_status(job, status, reason='installer_unavailable' if job['status'] == 'installing' else 'update_unavailable')
            self.node_retry = time.monotonic() + 15

    def write_status(self, job: dict, status: str, **extra) -> None:
        job.pop('reason', None)
        job.pop('package_source_node', None)
        job.update(status=status, **extra)
        worker.write_record(self.local_path, job)

    async def tick_node(self) -> None:
        if self.node_task and not self.node_task.done():
            return
        job = worker.read_record(self.local_path)
        if not job or job['status'] in TERMINAL:
            return
        if job['status'] == 'installing':
            result = worker.read_record(self.root / f"{job['job']}.result.json")
            if result is None and int(time.time()) - job['started_at'] > 920:
                success = job['release']['commit'] == self.build['commit']
                result = {'status': 'succeeded' if success else 'failed', 'reason': 'installer_interrupted'}
            if result is not None:
                if self.build['commit'] != job['release']['commit'] and result['status'] == 'succeeded':
                    result = {'status': 'failed', 'reason': 'running_commit_mismatch'}
                self.write_status(job, **result)
                await self.remote.work(self.audit_event, job.get('actor', 'grove'), job['source_node'], result['status'], job['job'])
            return
        if self.node_retry <= time.monotonic():
            self.node_task = asyncio.create_task(self.run_node(job))

    async def refresh_group_receipts(self) -> dict:
        batch = await asyncio.to_thread(self.read_group)
        if batch:
            before = dict(batch['nodes'])
            await self.reconcile_group_versions(batch, force=True)
            self.save_group_rows(batch, before)
        return await asyncio.to_thread(self.group_status)

    def save_group_rows(self, batch: dict, before: dict) -> None:
        changes = {node: row for node, row in batch['nodes'].items() if row != before.get(node)}
        if not changes:
            return
        latest = worker.read_record(self.group_path)
        if not latest or latest['job'] != batch['job']:
            return
        # A manual version check can finish while the coordinator is polling.
        # Apply only to rows that still describe the same observation.
        changes = {node: row for node, row in changes.items()
                   if latest['nodes'].get(node) in (before.get(node), row)}
        if changes:
            latest['nodes'].update(changes)
            worker.write_record(self.group_path, latest)

    async def reconcile_group_versions(self, batch: dict, *, force: bool = False) -> None:
        nodes = batch['nodes']
        commit = batch['release']['commit']
        candidates = sorted(node for node, row in nodes.items()
                            if (row['status'] in TERMINAL - {'succeeded'} and row.get('reason') != 'member_removed')
                            or (force and row['status'] == 'queued' and row.get('reason') == 'waiting_node'))
        target = None
        with suppress(ValidationError):
            target = release.Release.model_validate(batch['release'])

        def version_result(running, signed=None):
            if running == commit:
                return {'status': 'succeeded', 'reason': 'already_current'}
            if target and signed and signed.commit == running and signed.sequence > target.sequence:
                return {'status': 'succeeded', 'reason': 'older_release'}
            return None

        if self.local_id in candidates:
            candidates.remove(self.local_id)
            running = self.build.get('commit')
            installed = self.release_for_commit(running) if target and running != commit else None
            if result := version_result(running, installed):
                nodes[self.local_id] = result
        now = time.monotonic()
        if not candidates or (not force and now < self.group_version_check_at):
            return
        # Rotate the bounded batch so offline members cannot keep later peers from being checked.
        if not force:
            start = self.group_version_cursor % len(candidates)
            candidates = (candidates[start:] + candidates[:start])[:GROUP_BATCH_SIZE]
            self.group_version_cursor = start + len(candidates)
        self.group_version_check_at = now + GROUP_VERSION_CHECK_INTERVAL

        async def inspect_version(node):
            try:
                async with asyncio.timeout(GROUP_VERSION_CHECK_TIMEOUT):
                    status = await self.remote.peer_deployment(node)
                    running = status['build'].get('commit')
                    signed = None
                    if target and isinstance(running, str) and running != commit and re.fullmatch(r'[a-f0-9]{40}', running):
                        signed = self.release_for_commit(running)
                        if signed is None:
                            reply = await self.ask(node, {'action': 'release_for_commit', 'commit': running})
                            if reply and reply.get('release') is not None:
                                signed = release.Release.model_validate(reply['release'])
                    return version_result(running, signed)
            except (PeerError, TimeoutError, ValidationError):
                return None

        for start in range(0, len(candidates), GROUP_BATCH_SIZE):
            selected = candidates[start:start + GROUP_BATCH_SIZE]
            observations = await asyncio.gather(*(inspect_version(node) for node in selected))
            for node, result in zip(selected, observations, strict=True):
                if result:
                    nodes[node] = result

    async def tick_group(self) -> None:
        batch = await asyncio.to_thread(self.read_group)
        if not batch:
            return
        expires = batch['expires']
        nodes = batch['nodes']
        before = {node: dict(row) for node, row in nodes.items()}
        await self.reconcile_group_versions(batch)
        now = int(time.time())

        def current_job():
            latest = worker.read_record(self.group_path)
            return latest is not None and latest['job'] == batch['job']

        def save(node, result):
            row = {key: result[key] for key in ('status', 'reason') if isinstance(result.get(key), str) and len(result[key]) <= 64}
            package_source = result.get('package_source_node')
            if (row['status'] == 'downloading' and row.get('reason') == 'fetching_from_grove'
                    and isinstance(package_source, str) and package_source != node and package_source in members):
                row['package_source_node'] = package_source
            if row['status'] == 'waiting_grove' and row.get('reason', '').startswith('legacy_'):
                since = nodes[node].get('grove_wait_since', now)
                if now - since >= GROVE_RETRY_SECONDS:
                    row['status'] = 'failed'
                else:
                    row['grove_wait_since'] = since
            nodes[node] = row

        if expires <= now:
            for node, row in nodes.items():
                if row['status'] not in TERMINAL:
                    nodes[node] = {'status': 'expired'}
        elif any(row['status'] not in TERMINAL for row in nodes.values()):
            members = await self.remote.work(self.members)
            if not members or not current_job():
                return
            self.prepare_group_archives(release.Release.model_validate(batch['release']))
            rolling = batch.get('rolling_update')
            rolling_nodes = batch.get('rolling_nodes', [])
            rolling_until = grove_authorization.unsigned(rolling['grant'])['expires_at'] if rolling else 0

            def intent(node):
                identity = rolling if node in rolling_nodes else batch['identity']
                return {'job': batch['job'], 'release': batch['release'], 'identity': identity,
                        'expires': expires, 'target': node}

            async def offer(node):
                return await self.ask(node, {'action': 'offer', 'intent': intent(node)})

            targets = [node for node, row in nodes.items() if node != self.local_id and row['status'] not in TERMINAL]
            for start in range(0, len(targets), GROUP_BATCH_SIZE):
                if start and not current_job():
                    return
                candidates = targets[start:start + GROUP_BATCH_SIZE]
                results = await asyncio.gather(*(offer(node)
                                                 if node in members else asyncio.sleep(0, result={'status': 'unsupported', 'reason': 'member_removed'})
                                                 for node in candidates))
                retry = [index for index, (node, result) in enumerate(zip(candidates, results, strict=True))
                         if result and result.get('reason') == 'user_authorization_required'
                         and node not in rolling_nodes and rolling_until > int(time.time())]
                if retry:
                    # Stick to the same proof on subsequent polls. A recipient
                    # rejects reuse of an accepted job ID with a different proof.
                    latest = worker.read_record(self.group_path)
                    if not latest or latest['job'] != batch['job']:
                        return
                    rolling_nodes.extend(candidates[index] for index in retry)
                    latest['rolling_nodes'] = rolling_nodes
                    worker.write_record(self.group_path, latest)
                    answers = await asyncio.gather(*(offer(candidates[index]) for index in retry))
                    for index, answer in zip(retry, answers, strict=True):
                        results[index] = answer
                for node, result in zip(candidates, results, strict=True):
                    if result and result.get('status') in STATUSES:
                        save(node, result)
                    elif result is None:
                        nodes[node] = unreachable_group_row(nodes[node], now)
            if self.local_id in nodes and nodes[self.local_id]['status'] not in TERMINAL and current_job():
                try:
                    save(self.local_id, await self.accept(Offer.model_validate(intent(self.local_id))))
                except PeerError as error:
                    if (result := self.authorization_result(error)) is not None:
                        save(self.local_id, result)
        self.save_group_rows(batch, before)

    async def run(self) -> None:
        try:
            with suppress(*IO_ERRORS):
                current = self.cleanup_cache()
                for platform in release.TARGETS:
                    await asyncio.to_thread(seed_packages.prune_local, self.state, platform, signed=platform in current)
            while True:
                try:
                    await self.tick_node()
                    await self.tick_group()
                    if len(self.seed_archives) > len({platform for platform, _ in self.seed_archives.values()}):
                        self.prune_seed_archives(self.protected_archives())
                except IO_ERRORS as error:
                    LOG.warning('Grove update check deferred: %s', type(error).__name__)
                await asyncio.sleep(4)
        finally:
            tasks = [task for task, _ in self.downloads.values()] + list(self.seed_downloads.values())
            tasks.extend(task for task in (self.node_task, self.check_task, self.baseline_task) if task is not None)
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

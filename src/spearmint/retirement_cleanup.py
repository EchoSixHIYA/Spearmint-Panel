"""Local, post-shutdown retirement. Never take file names from an RPC or a service spec."""
from contextlib import closing
from itertools import zip_longest
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile

from .platforms import secure_private
from .state import StateError, private_path


# Never descend into workload trees (including legacy installations), user paths,
# backups, logs, Docker storage, or an arbitrary file named by a cache index.
PANEL = (
    'factor.key', 'grove-issuer.key', 'mesh-enrollment-ca.key', 'mesh-enrollment-ca.pem',
    'mesh-enrollment.json', 'grove-directory-seeds.json', 'grove-quorum-join.json',
    'panel-listener.json', 'panel-local.crt', 'panel-local.key',
    'seed-admission.json', 'first-run.json', 'start-setup.html', 'peer-runtime.json', 'lan-wake.json', 'lan-wake-v2.json',
)
CACHES = {
    'grove-service-sessions': re.compile(r'[0-9a-f]{64}\.json'),
    'grove-updates': re.compile(r'[0-9a-f]{64}\.archive|(?:seed-release|installed-release|seed-archives)\.json'),
    'seed-packages': re.compile(r'index\.json|spearmint-\d+\.\d+\.\d+-(?:windows-amd64-[0-9a-f]{8}\.zip|'
                                r'linux-(?:arm64|amd64)-[0-9a-f]{8}\.tar\.gz)'),
}
# Keep the service catalog even for external services that only had a panel registration.
# Never copy panel accounts, factor secrets, login state or the Grove continuity store.
PRESERVE = (
    'audit', 'peer_operation_audit', 'operation', 'peer_operation_origin', 'peer_receipt',
    'peer_receipt_v2', 'peer_outbound', 'peer_outbound_v2', 'service', 'service_protection',
    'grove_service_group', 'grove_service_group_run', 'frp_exposure', 'frp_request',
    'mesh_evidence_share', 'mesh_evidence_inbox', 'mesh_quarantine', 'grove_operation',
)


def regular(path: Path, *, directory=False):
    info = path.lstat()
    expected = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode) and info.st_nlink == 1
    if not expected or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise StateError(f'Unexpected entry in retirement inventory: {path.name}')
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def panel_files(state):
    root = state.directory
    regular(root, directory=True)
    if os.path.lexists(state.retirement_history):
        raise StateError('A retirement archive already exists')
    files = {}
    for name in PANEL:
        path = root / name
        if os.path.lexists(path):
            files[path] = regular(path)
    for name, pattern in CACHES.items():
        folder = root / name
        if os.path.lexists(folder):
            regular(folder, directory=True)
            for path in folder.iterdir():
                if pattern.fullmatch(path.name):
                    files[path] = regular(path)
    files[state.database] = regular(state.database)
    files[state.key_path] = regular(state.key_path)
    return files


def committed(state, db):
    from . import grove_retirement as retirement, grove_voters as voters

    receipt = voters.local_state(db).get('last_retirement')
    if not receipt:
        raise StateError('No committed retirement receipt')
    signer, data = voters.verified_node(retirement.RECEIPT, receipt)
    if not (signer == state.identity()[0] and data.get('cleanup') == retirement.UNINSTALL
            and data['target'] in (signer, retirement.ALL)
            and re.fullmatch('[a-f0-9]{32}', data['id']) and re.fullmatch('[a-f0-9]{64}', data['plan'])
            and db.execute('SELECT 1 FROM grove_realm WHERE frozen=? AND id=?',
                           (retirement.FROZEN, data['realm'])).fetchone()
            and db.execute("SELECT 1 FROM audit WHERE event='grove.retirement_committed' AND target=?",
                           (data['id'],)).fetchone()):
        raise StateError('Missing local authorization for panel removal')
    if retirement.inventory(state, db, True)['blockers']:
        raise StateError('Local state changed during retirement')
    return receipt


def archive(state, db, receipt):
    """Publish a private, verified offline database, never replace an earlier archive."""
    fd, filename = tempfile.mkstemp(dir=state.directory, prefix='.retirement-')
    os.close(fd)
    staging = Path(filename)
    try:
        secure_private(staging)
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'audit', 'operation', 'service', 'peer_operation_audit'} <= tables:
            raise StateError('Incomplete audit schema')
        queries = {}
        with closing(sqlite3.connect(staging)) as copy, copy:
            copy.execute('CREATE TABLE retirement(receipt TEXT NOT NULL, panel TEXT, installation TEXT)')
            copy.execute("INSERT INTO retirement VALUES (?, 'pending', 'pending')",
                         (json.dumps(receipt, sort_keys=True),))
            for table in PRESERVE:
                if table not in tables:
                    continue
                fields = 'operation_id, account_id' if table == 'grove_operation' else '*'
                query = f'SELECT {fields} FROM "{table}" ORDER BY rowid'
                rows = db.execute(query)
                names = ','.join('"' + f[0].replace('"', '""') + '"' for f in rows.description)
                copy.execute(f'CREATE TABLE "{table}" ({names})')
                values = ','.join('?' for _ in rows.description)
                copy.executemany(f'INSERT INTO "{table}" VALUES ({values})', rows)
                queries[table] = query
        with closing(sqlite3.connect(staging.as_uri() + '?mode=ro', uri=True)) as check:
            if check.execute('PRAGMA integrity_check').fetchall() != [('ok',)]:
                raise StateError('Retirement archive integrity check failed')
            for table, query in queries.items():
                saved = check.execute(f'SELECT * FROM "{table}" ORDER BY rowid')
                if any(a != b for a, b in zip_longest(map(tuple, db.execute(query)), saved)):
                    raise StateError(f'Retirement archive differs: {table}')
        # Exclusive publication under the same state directory, including on NTFS.
        os.link(staging, state.retirement_history)
    finally:
        staging.unlink(missing_ok=True)
    private_path(state.retirement_history, 0o600)
    if os.name == 'posix':
        fd = os.open(state.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def record(state, panel, installation):
    private_path(state.retirement_history, 0o600)
    with closing(sqlite3.connect(state.retirement_history.as_uri() + '?mode=rw', uri=True)) as db, db:
        db.execute('UPDATE retirement SET panel=?, installation=?', (panel, installation))


def finalize(state, uninstall):
    """Called only by the retiring process, holding server.lock after Uvicorn exits."""
    with state.lock('maintenance.lock', exclusive_now=True):
        state.verify()
        with state.connect() as db:
            db.execute('BEGIN EXCLUSIVE')
            receipt = committed(state, db)
            files = panel_files(state)
            archive(state, db, receipt)
        if any(os.path.lexists(str(state.database) + ext) for ext in ('-journal', '-wal', '-shm')):
            raise StateError('SQLite still has active files')
        for path, identity in files.items():
            regular(path.parent, directory=True)
            if regular(path) != identity:
                raise StateError(f'Panel file changed: {path.name}')
        panel = 'removed'
        for path, identity in files.items():
            try:
                regular(path.parent, directory=True)
                if regular(path) != identity:
                    raise StateError('Panel file changed')
                path.unlink()
            except (OSError, StateError):
                panel = 'incomplete'
                if path == state.database:
                    break
        record(state, panel, 'pending')
        installation = uninstall(state)
        record(state, panel, installation)
        return panel, installation

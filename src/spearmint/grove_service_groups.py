"""Signed Grove service group definitions. Owners keep their service registrations."""
from hashlib import sha256
import json
import re
import sqlite3

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from . import grove, grove_metadata
from .catalog import MAX_SERVICES
from .peer import quarantine
from .peer.credentials import NODE_ID, RANDOM_ID
from .peer.policy import require_pair
from .peer.protocol import PeerError, wire_b64
from .peer.service_setup import LocalAdmin
from .service_groups import GROUP_VERSION, SERVICE_ID, ServiceGroups, groups_from
from .state import audit


METHOD = 'grove.service_groups.page.v1'
KIND = 'grove-service-group'
PAGE_SIZE = 8
RECORD_LIMIT = 16384
REVISION_LIMIT = 2**53 - 1


class Member(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')
    node_id: str = Field(pattern=f'^{NODE_ID.pattern}$')
    service_id: str = Field(pattern=SERVICE_ID)
    status_only: bool = False
    name: str = Field(default='', max_length=80)


class Definition(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')
    name: str = Field(min_length=1, max_length=80)
    members: list[Member] = Field(min_length=1, max_length=MAX_SERVICES)


class Edit(Definition):
    id: str = Field(pattern=SERVICE_ID)
    version: str | None = Field(default=None, pattern=GROUP_VERSION)


class Ref(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')
    id: str = Field(pattern=SERVICE_ID)
    version: str = Field(pattern=GROUP_VERSION)


def clean_definition(definition: Definition) -> dict:
    members = definition.members
    name = definition.name.strip()
    if not name or not name.isprintable():
        raise PeerError('INVALID_REQUEST', '无效的服务组名称。')
    if len({(item.node_id, item.service_id) for item in members}) != len(members):
        raise PeerError('INVALID_REQUEST', '同一个服务只能在组内选一次。')
    if any(item.name and not item.name.isprintable() for item in members):
        raise PeerError('INVALID_REQUEST', '无效的服务名称。')
    return {'name': name, 'members': [item.model_dump() for item in members]}


class Definitions:
    def __init__(self, state, local_id, *, initialize=True):
        self.state, self.local_id = state, local_id
        if not initialize:
            return
        # These optional tables are additive and are preserved in existing SQLite backups.
        # Nodes can install this release through the same-schema Grove updater.
        with state.connect(write=True) as db:
            db.execute('''CREATE TABLE IF NOT EXISTS grove_service_group (
                realm TEXT NOT NULL, id TEXT NOT NULL, revision INTEGER NOT NULL, author TEXT NOT NULL,
                definition TEXT, envelope TEXT NOT NULL, PRIMARY KEY(realm, id)
            )''')
            db.execute('''CREATE TABLE IF NOT EXISTS grove_service_group_run (
                realm TEXT NOT NULL, group_id TEXT NOT NULL, job TEXT NOT NULL,
                PRIMARY KEY(realm, group_id)
            )''')

    def realm(self, db):
        realm = grove_metadata.realm_id(db)
        if realm is None or not grove_metadata.enabled(db, self.local_id):
            raise PeerError('OFFLINE', '当前面板正在等待 Grove 成员目录。')
        return realm

    @staticmethod
    def record(db, realm, group_id):
        return db.execute('SELECT * FROM grove_service_group WHERE realm=? AND id=?', (realm, group_id)).fetchone()

    @staticmethod
    def view(row):
        if row is None or row['definition'] is None:
            return None
        return {'id': row['id'], 'version': sha256(row['envelope'].encode()).hexdigest(), **json.loads(row['definition'])}

    def current(self, actor, group_id):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            LocalAdmin(actor).require(db)
            realm = self.realm(db)
            return realm, self.view(self.record(db, realm, group_id))

    def public(self, actor):
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            LocalAdmin(actor).require(db)
            try:
                realm = self.realm(db)
            except PeerError:
                return {'configured': False, 'groups': [], 'superseded': []}
            records = db.execute('SELECT * FROM grove_service_group WHERE realm=? ORDER BY id', (realm,)).fetchall()
            jobs = {row['group_id']: json.loads(row['job']) for row in db.execute(
                'SELECT group_id,job FROM grove_service_group_run WHERE realm=?', (realm,))}
        return {'configured': True, 'groups': [
            {**group, 'operation': public_job(jobs.get(group['id']), actor.account_id)}
            for row in records if (group := self.view(row)) is not None
        ], 'superseded': [row['id'] for row in records]}

    def signed(self, realm, group_id, revision, definition):
        local, public = self.state.identity()
        return grove.signed(KIND, {'realm': realm, 'id': group_id, 'revision': revision,
                                  'author': local, 'public_key': wire_b64(public),
                                  'definition': definition}, self.state.signing_key())

    def store(self, db, realm, document):
        data = grove_metadata.verify(document, KIND, RECORD_LIMIT)
        if (data.keys() != {'realm', 'id', 'revision', 'author', 'public_key', 'definition'}
                or data['realm'] != realm or not isinstance(data['id'], str) or not RANDOM_ID.fullmatch(data['id'])
                or type(data['revision']) is not int or not 1 <= data['revision'] <= REVISION_LIMIT
                or not grove_metadata.enabled(db, data['author'])):
            raise PeerError('DENIED', 'Invalid Grove service group author or revision')
        definition = data['definition']
        if definition is not None:
            definition = clean_definition(Definition.model_validate(definition))
        db.execute('''INSERT INTO grove_service_group VALUES (?,?,?,?,?,?)
                   ON CONFLICT(realm,id) DO UPDATE SET revision=excluded.revision, author=excluded.author,
                       definition=excluded.definition, envelope=excluded.envelope
                   WHERE (excluded.revision,excluded.author,excluded.envelope) >
                         (grove_service_group.revision,grove_service_group.author,grove_service_group.envelope)''',
                   (realm, data['id'], data['revision'], data['author'],
                    json.dumps(definition) if definition is not None else None, grove.encoded(document).decode()))

    def save(self, actor, reference, definition):
        with self.state.connect(write=True) as db:
            LocalAdmin(actor).require(db)
            from .grove_voters import require_no_transition
            require_no_transition(db)
            realm = self.realm(db)
            old = self.record(db, realm, reference.id)
            before = self.view(old)
            if reference.version != (before['version'] if before else None) or (old is not None and before is None):
                raise PeerError('CONFLICT', '服务组已变化，请刷新后重试。')
            if definition:
                for member in definition['members']:
                    if (not grove_metadata.enabled(db, member['node_id'])
                            and member['node_id'] not in getattr(getattr(self, 'grafts', None), 'targets', {})):
                        raise PeerError('NOT_FOUND', '所选节点已退出 Grove。')
                self.check_shared(db, realm, reference.id, definition)
            revision = (old['revision'] if old else 0) + 1
            self.store(db, realm, self.signed(realm, reference.id, revision, definition))
            audit(db, actor.operation_actor, actor.address, 'service.group.saved' if definition else 'service.group.removed', reference.id)
            return self.view(self.record(db, realm, reference.id)) or {'removed': True}

    @staticmethod
    def check_shared(db, realm, group_id, definition):
        proposed = {(item['node_id'], item['service_id']): item['status_only'] for item in definition['members']}
        for row in db.execute('SELECT definition FROM grove_service_group WHERE realm=? AND id<>? AND definition IS NOT NULL',
                              (realm, group_id)):
            for member in json.loads(row['definition'])['members']:
                key = (member['node_id'], member['service_id'])
                if key in proposed and not (proposed[key] and member['status_only']):
                    raise PeerError('CONFLICT', '共享服务在每个组中都须设为仅显示状态。')

    def import_legacy(self):
        with self.state.connect(write=True) as db:
            realm = grove_metadata.realm_id(db)
            if realm is None or not grove_metadata.enabled(db, self.local_id):
                return False
            services = ServiceGroups.services(db)
            names = {service.id: service.name for service in services}
            for group_id, group in groups_from(services).items():
                if self.record(db, realm, group_id) is not None:
                    continue
                definition = {'name': group['name'], 'members': [
                    {**member, 'node_id': self.local_id, 'name': names[member['service_id']]} for member in group['members']
                ]}
                self.store(db, realm, self.signed(realm, group_id, 1, definition))
        return True

    def page(self, pair, params):
        if (params.keys() != {'realm', 'after'} or not isinstance(params['after'], str)
                or (params['after'] and not RANDOM_ID.fullmatch(params['after']))):
            raise PeerError('INVALID_REQUEST', 'Invalid Grove service group cursor')
        with self.state.connect(read_only=True) as db:
            db.execute('BEGIN')
            require_pair(db, pair)
            if (pair.legacy or quarantine.contains(db, pair.node_id) or not grove_metadata.enabled(db, pair.node_id)
                    or params['realm'] != self.realm(db)):
                raise PeerError('DENIED', 'Grove service groups require a current member')
            rows = db.execute('SELECT id,envelope FROM grove_service_group WHERE realm=? AND id>? ORDER BY id LIMIT ?',
                              (params['realm'], params['after'], PAGE_SIZE + 1)).fetchall()
        return {'records': [json.loads(row['envelope']) for row in rows[:PAGE_SIZE]],
                'next': rows[PAGE_SIZE - 1]['id'] if len(rows) > PAGE_SIZE else ''}

    def merge(self, realm, records):
        if not isinstance(records, list) or len(records) > PAGE_SIZE:
            raise PeerError('PROTOCOL', 'Invalid Grove service group page')
        if not records:
            return
        with self.state.connect(write=True) as db:
            if realm != self.realm(db):
                return
            for document in records:
                try:
                    self.store(db, realm, document)
                except (PeerError, ValidationError, ValueError):
                    continue


def public_job(job, account):
    if job is None:
        return None
    fields = ('request_id', 'version', 'action', 'status', 'completed', 'total',
              'current_node_id', 'current_service_id', 'reason', 'receipts', 'progress_revision')
    return {key: job[key] for key in fields if key in job} | {'can_resume': job['account'] == account}

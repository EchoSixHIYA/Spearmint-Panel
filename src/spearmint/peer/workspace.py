"""Read and edit a Grove node's workspace using its current login identity."""
from contextlib import ExitStack
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, HttpUrl, ValidationError, field_validator

from .. import grove_authorization, service_config_file
from ..catalog import get_service
from ..control import ControlError, operation_data
from ..platforms import capabilities
from ..service_details import update_service_details
from ..service_removal import unregister
from ..service_handoff import kind as handoff_kind
from ..service_mode import change_mode, ModeChangeError
from ..service_boot import BOOT_ACTOR
from ..state import StateError, audit
from ..deployment_location import owns_code
from .grove_service_admin import GroveServiceAdmin, require_member
from .service_setup import LocalAdmin
from .protocol import PeerError, WORKSPACE_CONFIG_METHOD


CONFIG_ACTIONS = frozenset({'config-read', 'config-save'})


class Target(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    service_id: str = Field(pattern=r'^[a-f0-9]{32}$')


class Versioned(Target):
    version: int = Field(ge=1, le=2**53 - 1)


class AccessLink(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, str_strip_whitespace=True)
    label: str = Field(min_length=1, max_length=60)
    url: str = Field(min_length=1, max_length=400)

    @field_validator('label')
    @classmethod
    def printable_label(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError('Use a printable link name')
        return value

    @field_validator('url')
    @classmethod
    def web_address(cls, value: str) -> str:
        if not value.lower().startswith(('http://', 'https://')) or any(
                char == '\\' or char.isspace() or not char.isprintable() for char in value):
            raise ValueError('Use a complete HTTP or HTTPS address')
        address = HttpUrl(value)
        if address.username is not None or address.password is not None:
            raise ValueError('Do not include login credentials in the address')
        return value


class Details(Versioned):
    name: str = Field(min_length=1, max_length=80)
    endpoint: str | None = Field(default=None, max_length=180)
    access_links: list[AccessLink] | None = Field(default=None, max_length=8)
    autostart: bool | None = None
    config_path: str | None = Field(default=None, max_length=1024)


class ConfigSave(Versioned):
    revision: str = Field(pattern=r'^[a-f0-9]{64}$')
    content: str = Field(max_length=service_config_file.TEXT_LIMIT)


class Mode(Versioned):
    mode: str = Field(pattern=r'^(observe|manage)$')


class MeshPort(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    expected_port: int = Field(ge=1024, le=65535)
    port: int = Field(ge=1024, le=65535)


class MeshListener(MeshPort):
    expected_bind_ip: str = Field(min_length=1, max_length=45)
    bind_ip: str = Field(min_length=1, max_length=45)


class PanelChange(MeshListener):
    kind: Literal['panel']
    expected_https: bool
    https: bool


class Workspace:
    method = 'grove.workspace.v1'
    port_method = 'grove.workspace.mesh_port.v1'
    runtime_method = 'grove.workspace.runtime.v1'
    config_method = WORKSPACE_CONFIG_METHOD

    def __init__(self, state, node_id, controller, metrics, docker_socket, groups=None, *, manager=None):
        self.state, self.node_id, self.controller = state, node_id, controller
        self.metrics, self.docker_socket = metrics, docker_socket
        self.groups = groups
        self.manager = manager

    def dispatch(self, pair, params, scope='services', *, config=False):
        if params.keys() != {'identity', 'action', 'body'} or not isinstance(params['action'], str):
            raise PeerError('INVALID_REQUEST', 'Invalid workspace request')
        if scope == grove_authorization.SERVICE_CONTROL and params['action'] not in grove_authorization.SERVICE_WORKSPACE:
            raise PeerError('INVALID_REQUEST', 'Invalid service session request')
        if (scope == 'voters') != (params['action'] in {'mesh-port', 'wake'}):
            raise PeerError('INVALID_REQUEST', 'Invalid Mesh settings request')
        if config != (params['action'] in CONFIG_ACTIONS):
            raise PeerError('INVALID_REQUEST', 'Invalid configuration request')
        if params['action'] == 'host':
            with self.state.connect(read_only=True) as db:
                require_member(db, self.node_id, pair)
            return self.host(params['body'])
        actor = GroveServiceAdmin.from_wire(self.node_id, pair, params['identity'], scope)
        return self.request(actor, params['action'], params['body'])

    def host(self, body):
        if not isinstance(body, dict) or body.keys() - {'trend'} or type(body.get('trend', False)) is not bool:
            raise PeerError('INVALID_REQUEST', 'Invalid host metrics request')
        return {'node_id': self.node_id, 'platform': capabilities(), 'metrics': self.metrics.snapshot(),
                **({'trend': self.metrics.trend()} if body.get('trend') else {}), 'workspace': 1}

    def request(self, actor, action, body):
        if not isinstance(body, dict):
            raise PeerError('INVALID_REQUEST', 'Invalid workspace parameters')
        with self.state.connect(read_only=True) as db:
            actor.require(db)
        try:
            if action == 'host':
                return self.host(body)
            if action == 'wake':
                from .wake import request
                return request(self.state, self.manager, actor, body)
            if action == 'mesh-port':
                if body.get('kind') == 'panel':
                    return self.panel(actor, None if body.keys() == {'kind'} else PanelChange.model_validate(body))
                model = MeshListener if 'bind_ip' in body else MeshPort
                return self.mesh_port(actor, model.model_validate(body) if body else None)
            if action == 'detail':
                return self.detail(actor, Target.model_validate(body).service_id)
            if action in CONFIG_ACTIONS:
                return self.config(actor, action, body)
            if action in {'group-save', 'group-delete', 'group-run'} and self.groups is not None:
                return self.groups.request(actor, action, body)
            if action in {'edit', 'remove', 'handoff', 'mode'}:
                model = Details if action == 'edit' else Mode if action == 'mode' else Versioned
                selection = model.model_validate(body)
                identity = actor.actor if isinstance(actor, LocalAdmin) else actor
                with self.state.lock('maintenance.lock', exclusive_now=True):
                    if action == 'edit':
                        links = selection.access_links
                        update_service_details(self.state, selection.service_id, identity,
                            name=selection.name, endpoint=selection.endpoint, version=selection.version,
                            access_links=[link.model_dump() for link in links] if links is not None else None,
                            autostart=selection.autostart, config_path=selection.config_path)
                    elif action in {'remove', 'handoff'}:
                        unregister(self.state, selection.service_id, actor=identity, version=selection.version,
                                   handover=action == 'handoff')
                        return {'removed': True}
                    else:
                        change_mode(self.state, selection.service_id, selection.mode, actor=identity,
                                    docker_socket=self.docker_socket, version=selection.version)
                return self.detail(actor, selection.service_id)
        except ValidationError as error:
            raise PeerError('INVALID_REQUEST', 'Invalid workspace parameters') from error
        except (ControlError, ModeChangeError) as error:
            code = 'NOT_FOUND' if error.status == 404 else 'DENIED' if error.status in {401, 403} else 'CONFLICT'
            raise PeerError(code, str(error)) from error
        except StateError as error:
            raise PeerError('CONFLICT', str(error)) from error
        raise PeerError('INVALID_REQUEST', 'Unknown workspace action')

    def panel(self, actor, change: PanelChange | None):
        from .. import grove_voters
        from ..panel_listener import Endpoint
        listener = getattr(self.manager, 'panel_listener', None)
        if listener is None:
            raise PeerError('UNSUPPORTED_METHOD', '此节点未启用网页监听管理。')
        if not change:
            return {'node_id': self.node_id, **listener.info()}
        try:
            previous = Endpoint(change.expected_bind_ip, change.expected_port, change.expected_https)
            endpoint = Endpoint(change.bind_ip, change.port, change.https)
        except ValueError as exc:
            raise PeerError('INVALID_REQUEST', '请检查网页监听地址，非本机访问必须启用 HTTPS。') from exc
        with self.state.lock('maintenance.lock', exclusive_now=True):
            with self.state.connect(write=True) as db:
                actor.require(db)
                grove_voters.require_no_transition(db)
                row = db.execute('SELECT listen_port FROM mesh_profile WHERE singleton=1').fetchone()
                if row and row[0] == endpoint.port:
                    raise PeerError('CONFLICT', '此端口已用于 Mesh。')
                identity = actor.actor if isinstance(actor, LocalAdmin) else actor
                audit(db, identity.operation_actor, identity.address, 'panel.listener_change_requested',
                      self.node_id, reason=f'{previous.bind_ip}:{previous.port} -> {endpoint.bind_ip}:{endpoint.port}')
            return {'node_id': self.node_id, **listener.change(previous, endpoint)}

    def mesh_port(self, actor, change: MeshPort | None):
        manager = self.manager
        if manager is None or manager.grove_endpoints is None:
            raise PeerError('MESH_NOT_CONFIGURED', '此节点尚未启用 Grove 自动端点。')
        advertised = manager.grove_endpoints.advertise_port
        with ExitStack() as stack:
            if change:
                stack.enter_context(self.state.lock('maintenance.lock', exclusive_now=True))
            with self.state.connect(write=bool(change), read_only=not change) as db:
                actor.require(db)
                row = db.execute('SELECT bind_ip,listen_port FROM mesh_profile WHERE singleton=1').fetchone()
                if not row:
                    raise PeerError('MESH_NOT_CONFIGURED', '此节点尚未配置 Mesh。')
                port = row['listen_port']
                address = row['bind_ip']
                new_address = change.bind_ip if isinstance(change, MeshListener) else address
                if change and (change.port != port or new_address != address):
                    from .. import grove_voters
                    grove_voters.require_no_transition(db)
                    if port != change.expected_port or (isinstance(change, MeshListener)
                                                        and address != change.expected_bind_ip):
                        raise PeerError('MESH_PORT_CHANGED', '端口已被其他管理员修改，请刷新后再试。')
                    # Keep the socket reserved through commit. Failure rolls both changes back.
                    if new_address != address:
                        from .pairing import fixed_mesh_ip
                        try:
                            new_address = fixed_mesh_ip(new_address)
                        except ValueError as error:
                            raise PeerError('INVALID_REQUEST', '请填写目标节点的网卡 IP。') from error
                    panel = getattr(manager, 'panel_listener', None)
                    if panel and change.port == panel.current.port:
                        raise PeerError('CONFLICT', '此端口已用于网页面板。')
                    stack.enter_context(manager.reserve_listener(new_address, change.port))
                    db.execute('''UPDATE mesh_profile SET bind_ip=?,listen_port=?,address_record=NULL,address_issued_at=0
                                  WHERE singleton=1''', (new_address, change.port))
                    identity = actor.actor if isinstance(actor, LocalAdmin) else actor
                    audit(db, identity.operation_actor, identity.address, 'mesh.listener_port_changed',
                          self.node_id, reason=f'{address}:{port} -> {new_address}:{change.port}')
                    address, port = new_address, change.port
        return {'node_id': self.node_id, 'bind_ip': address, 'port': port,
                'listening': manager.listener_port == port and manager.listener_address == address,
                'advertise_port': advertised}

    def config(self, actor, action, body):
        selection = (ConfigSave if action == 'config-save' else Target).model_validate(body)
        try:
            with self.state.lock('maintenance.lock', exclusive_now=True):
                with self.state.connect(write=action == 'config-save', read_only=action == 'config-read') as db:
                    actor.require(db)
                    service = get_service(db, selection.service_id)
                    if service is None:
                        raise PeerError('NOT_FOUND', '服务已取消登记。')
                    if action == 'config-read':
                        return service_config_file.read(service)
                    if service.version != selection.version:
                        raise PeerError('CONFIG_CHANGED', '服务配置已变化，请重新打开文件。')
                    result = service_config_file.save(service, selection.revision, selection.content)
                    identity = actor.actor if isinstance(actor, LocalAdmin) else actor
                    audit(db, identity.operation_actor, identity.address, 'service.config.saved', service.id)
                    return result
        except FileNotFoundError as error:
            raise PeerError('FILE_UNAVAILABLE', '目标节点没有找到该配置文件。') from error
        except OSError as error:
            raise PeerError('FILE_UNAVAILABLE', '目标节点无法读写该文件，请检查权限或文件占用。') from error

    def detail(self, actor, service_id):
        with self.state.connect(read_only=True) as db:
            actor.require(db)
            service = get_service(db, service_id)
            if service is None:
                raise PeerError('NOT_FOUND', 'Service is no longer registered')
            operation_actor = actor.actor.operation_actor if isinstance(actor, LocalAdmin) else actor.operation_actor
            operations = [operation_data(row, db=db) for row in db.execute(
                'SELECT * FROM operation WHERE service_id=? AND actor IN (?,?) ORDER BY rowid DESC LIMIT 12',
                (service_id, operation_actor, BOOT_ACTOR))]
            protected = db.execute('SELECT 1 FROM service_protection WHERE service_id=?', (service_id,)).fetchone() is not None
            mapped = db.execute("SELECT 1 FROM frp_exposure WHERE service_id=? AND status IN ('starting','running','revoking')", (service_id,)).fetchone() is not None
        observation = self.controller.observe(service)
        described = self.controller.describe(service)
        foreground = service.driver == 'process' and not service.existing_system_service
        stopped = described['observation']['status'] in {'stopped', 'failed'} and not described['observation']['stale']
        resources = self.controller.service_metrics.snapshot(service, observation)
        if isinstance(actor, GroveServiceAdmin) and actor.scope == grove_authorization.SERVICE_CONTROL:
            described.pop('endpoint', None)
            described.pop('registered_target', None)
            return {**described, 'node_id': self.node_id, 'operations': operations, 'resources': resources,
                    'managed': service.managed, 'can_edit_details': False, 'can_change_mode': False, 'can_unregister': False,
                    'controls_only': True}
        return {**described, 'node_id': self.node_id, 'operations': operations, 'command': service.spec.get('command'),
                'can_edit_command': service.editable_command and not protected,
                'command_unverified': 'command_fallback' in service.spec,
                'access_links': service.spec.get('access_links', []),
                'config_path': service.spec.get('config_path'),
                'autostart': service.spec.get('autostart') is True, 'can_set_autostart': service.managed,
                'deployment': service.spec.get('deployment'), 'can_deploy': owns_code(service),
                'resources': resources,
                'handoff': handoff_kind(service),
                'can_edit_details': True, 'can_unregister': not protected and not mapped and (not foreground or stopped),
                'unregister_reason': '请先撤销此服务的公网映射，再取消登记。' if mapped else '请先停止此程序，再取消登记。' if foreground and not stopped else None,
                'can_change_mode': not foreground, 'managed': service.managed, 'approval_required': False}

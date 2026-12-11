"""Cross-node group ordering and durable recovery over owned Mesh fixtures."""
import asyncio
from contextlib import ExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from spearmint.catalog import register
from spearmint.control import Controller
from spearmint.grove_group_runs import Run, Runs
from spearmint.grove_service_groups import Definitions, Edit, Ref
from spearmint.peer.approval_format import operator_id
from spearmint.peer.operations import PeerOperations
from spearmint.peer.outbound import OutboundOperations
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError
from spearmint.peer.service_setup import LocalAdmin
from spearmint.peer.services import GROVE_SERVICE, GROVE_SERVICE_RUNTIME, PeerServices
from spearmint.service_groups import ServiceGroups
from test_grove_voters import VoterFixture
from test_service_groups import Driver


class Panel:
    grove_service = PeerServices.grove_service
    account_action = PeerServices.account_action
    request = staticmethod(PeerServices.request)
    service_inventory = PeerServices.service_inventory
    adaptive, workspace = None, None

    def __init__(self, state, controller, peers):
        self.state, self.controller, self.peers = state, controller, peers
        self.local_id = state.identity()[0]
        self.operations = PeerOperations(state, self.local_id, 'Fixture', controller)
        self.outbound = OutboundOperations(state, self.local_id)
        self.account_operator_id = operator_id(state.signing_key().public_key())
        self.account_locks = {}
        self.disconnected = set()
        self.lost_submit = None

    def pair_for(self, node):
        with self.state.connect(read_only=True) as db:
            return configured(db, node)

    @staticmethod
    async def work(method, *args, **kwargs):
        return method(*args)

    @staticmethod
    def record_failure(*_args):
        pass

    async def call(self, node, method, params, **_kwargs):
        if node in self.disconnected:
            raise PeerError('OFFLINE', 'Owned fixture is offline')
        assert method in {GROVE_SERVICE, GROVE_SERVICE_RUNTIME}, method
        panel = self.peers[node]
        scope = 'services'
        if method == GROVE_SERVICE_RUNTIME:
            from spearmint.grove_authorization import SERVICE_CONTROL
            scope = SERVICE_CONTROL
        result = PeerServices.grove_service_rpc(panel, panel.pair_for(self.local_id), params, scope)
        if params['action'] == 'submit' and self.lost_submit == node:
            self.lost_submit = None
            raise PeerError('TIMEOUT', 'Owned fixture lost an already accepted reply')
        return result

class GroveGroupTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        root = Path('work/tmp/grove-service-groups')
        root.mkdir(parents=True, exist_ok=True)
        temporary = TemporaryDirectory(dir=root)
        self.addCleanup(temporary.cleanup)
        self.fixture = VoterFixture(Path(temporary.name).resolve())
        self.states = self.fixture.states
        self.actor = self.fixture.login()
        self.definitions, self.drivers, self.controllers, self.members = [], [], [], []
        self.panels = {}
        for index, state in enumerate(self.states):
            node = state.identity()[0]
            driver = Driver()
            controller = Controller(state, {'docker': driver})
            self.definitions.append(Definitions(state, node))
            self.drivers.append(driver)
            self.controllers.append(controller)
            self.members.append(register(state, 'docker', ('模型', '网关', '共享缓存')[index],
                str(index + 1) * 64, {'stop_timeout': 5}, managed=True))
            self.panels[node] = Panel(state, controller, self.panels)
        self.source = self.panels[self.members[0].node_id]
        self.runs = Runs(self.definitions[0], self.source, self.controllers[0])
        self.payload = {'id': uuid4().hex, 'name': 'API 站点', 'members': [
            {'node_id': service.node_id, 'service_id': service.id, 'status_only': index == 2}
            for index, service in enumerate(self.members)]}

    def sync(self, sender, recipient):
        destination = self.definitions[recipient]
        source = self.definitions[sender]
        realm = self.fixture.realm['id']
        pair = self.panels[source.local_id].pair_for(destination.local_id)
        page = source.page(pair, {'realm': realm, 'after': ''})
        destination.merge(realm, page['records'])
        return page['records']

    def current(self, group):
        return next(item for item in self.definitions[0].public(self.actor)['groups'] if item['id'] == group['id'])['operation']

    async def execute(self, group, action, key, *, resume=False):
        await self.runs.start(self.actor, Run(id=group['id'], version=group['version'], action=action,
                                             request_id=key, resume=resume))
        await asyncio.wait_for(self.runs.tasks[group['id']], 12)
        return self.current(group)

    async def test_members_run_in_order_resume_lost_reply_and_retry_confirmed_failure(self):
        group = await self.runs.edit(self.actor, Edit.model_validate(self.payload), True)
        gateway = self.members[1].node_id
        starts = uuid4().hex
        with ExitStack() as stack, patch('spearmint.grove_group_runs.POLL_INTERVAL', .05):
            for controller in self.controllers:
                stack.enter_context(controller.running())
            self.source.disconnected.add(gateway)
            paused = await self.execute(group, 'start', starts)
            self.assertEqual((paused['status'], paused['reason'], paused['completed']), ('paused', 'OFFLINE', 1))
            self.assertEqual(paused['current_node_id'], gateway)
            self.assertEqual(self.drivers[0].actions, [('start', '模型')])
            self.assertFalse(self.drivers[1].actions)

            self.source.disconnected.clear()
            self.source.lost_submit = gateway
            lost = await self.execute(group, 'start', starts, resume=True)
            self.assertEqual((lost['status'], lost['reason'], lost['completed']), ('paused', 'TIMEOUT', 1))
            self.runs = Runs(self.definitions[0], self.source, self.controllers[0])
            resumed = await self.execute(group, 'start', starts, resume=True)
            self.assertEqual((resumed['status'], resumed['completed']), ('succeeded', 2))
            self.assertEqual(self.drivers[0].actions, [('start', '模型')])
            self.assertEqual(self.drivers[1].actions, [('start', '网关')])

            stops = uuid4().hex
            self.drivers[1].fail = '网关'
            failed = await self.execute(group, 'stop', stops)
            self.assertEqual((failed['status'], failed['completed']), ('paused', 0))
            self.assertEqual(failed['receipts'][0]['receipt']['status'], 'failed')
            self.assertEqual(self.drivers[0].actions, [('start', '模型')])
            self.drivers[1].fail = None
            stopped = await self.execute(group, 'stop', stops, resume=True)
            self.assertEqual((stopped['status'], stopped['completed']), ('succeeded', 2))
            self.assertEqual(self.drivers[1].actions, [('start', '网关'), ('stop', '网关'), ('stop', '网关')])
            self.assertEqual(self.drivers[0].actions, [('start', '模型'), ('stop', '模型')])
            self.assertFalse(self.drivers[2].actions)

    async def test_replication_edits_and_deletion_survive_replay(self):
        group = await self.runs.edit(self.actor, Edit.model_validate(self.payload), True)
        self.sync(0, 1)
        actor = self.fixture.login(1)
        received = self.definitions[1].public(actor)['groups'][0]
        self.assertEqual(received['members'], group['members'])
        self.assertEqual(received['version'], group['version'])
        panel = self.panels[self.members[1].node_id]
        runs = Runs(self.definitions[1], panel, self.controllers[1])
        second = await runs.edit(actor, Edit(id=group['id'], version=received['version'], name='新网关配置',
                                            members=list(reversed(received['members']))), True)
        self.assertNotEqual(second['version'], group['version'])
        self.sync(1, 0)
        self.sync(1, 2)
        observer = self.fixture.login(2)
        self.assertEqual(self.definitions[2].public(observer)['groups'][0]['version'], second['version'])
        self.assertEqual(self.definitions[0].public(self.actor)['groups'][0]['name'], '新网关配置')

    async def test_local_groups_are_imported_once_and_removal_keeps_services(self):
        node, service = self.members[0].node_id, self.members[0].id
        legacy = ServiceGroups(self.states[0], self.controllers[0], None).request(LocalAdmin(self.actor), 'group-save',
            {'id': uuid4().hex, 'name': '已有服务组', 'members': [{'service_id': service}]})
        self.assertTrue(self.definitions[0].import_legacy())
        before = self.definitions[0].public(self.actor)['groups'][0]
        self.assertEqual(before['id'], legacy['id'])
        self.assertEqual(before['members'][0]['node_id'], node)
        stale = self.sync(0, 1)
        await self.runs.edit(self.actor, Ref(id=before['id'], version=before['version']), False)
        self.sync(0, 1)
        self.definitions[1].merge(self.fixture.realm['id'], stale)
        self.definitions[0].import_legacy()
        self.assertEqual(self.definitions[0].public(self.actor)['groups'], [])
        self.assertEqual(self.definitions[0].public(self.actor)['superseded'], [legacy['id']])
        actor = self.fixture.login(1)
        self.assertEqual(self.definitions[1].public(actor)['groups'], [])
        self.assertEqual(self.runs.local_catalog(self.actor)[service]['name'], '模型')

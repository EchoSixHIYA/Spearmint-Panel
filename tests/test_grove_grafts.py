"""Two disposable realms. The only TCP traffic here is loopback."""
import asyncio
from pathlib import Path
import socket
import json
from spearmint.catalog import register
from spearmint.control import Controller
from spearmint.peer.operations import PeerOperations
from test_service_groups import Driver
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from grove_fixture import GroveFixture
from spearmint import grove_grafts as grafts, grove_retirement
from spearmint.peer import graft_transport as wire
from spearmint.peer.manager import PeerManager
from spearmint.peer.protocol import PeerError
from spearmint.peer.services import PeerServices


class Local:
    def __init__(self, state):
        self.state = state
        self.local_id = state.identity()[0]
        self.manager = PeerManager(state, self.local_id)
        self.grafts = grafts.Grafts(state, self)
        self.manager.graft_transport = self.grafts.transport
        self.workspace = SimpleNamespace(groups=None)
        self.driver = Driver()
        self.controller = Controller(state, {'docker': self.driver})
        self.operations = PeerOperations(state, self.local_id, 'Graft fixture', self.controller)

    service_as = PeerServices.service_as
    service_inventory = PeerServices.service_inventory

    def statuses(self):
        return []

    async def work(self, fn, *args):
        return await asyncio.to_thread(fn, *args)

    async def call(self, *args, **kwargs):
        raise PeerError('OFFLINE', 'No other local paths in fixture')


class GraftTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        for digit in 'ab':
            root = base / digit
            root.mkdir()
            fixture = GroveFixture(root, realm_digit=digit, member_origins={0: 'https://127.0.0.1:8765'})
            state = fixture.states[0]
            from spearmint.peer.credentials import ca_certificate, make_csr, sign_csr
            from spearmint.peer.pairing import configure_mesh
            from spearmint.mesh_enrollment import subject_name
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
            from cryptography.hazmat.primitives.serialization import Encoding
            key = Ed25519PrivateKey.generate()
            ca = ca_certificate(key)
            local = state.identity()[0]
            host = subject_name(local)
            leaf = sign_csr(make_csr(state.signing_key(), host), key, ca, local, host)
            configure_mesh(state, digit * 32, '192.168.56.10', 8766, ca.public_bytes(Encoding.PEM),
                           leaf.public_bytes(Encoding.PEM))
            setattr(self, digit, Local(state))
            setattr(self, digit + '_actor', fixture.login())

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    @patch.object(wire.Transport, 'reconnect', lambda self: None)
    async def test_pair_switch_restart_and_governance_boundary(self):
        a, b = self.a.grafts, self.b.grafts
        invite = await a.manage(self.a_actor, {'action': 'invite'})
        link = invite['id']
        with self.assertRaises(PeerError):
            await b.manage(self.b_actor, {'action': 'accept', 'code': invite['code'] + 'A'})
        answer = await b.manage(self.b_actor, {'action': 'accept', 'code': invite['code']})
        confirm = {'action': 'confirm', 'code': answer['code']}
        await a.manage(self.a_actor, confirm)
        with self.assertRaises(PeerError):
            await a.manage(self.a_actor, confirm)
        for panel, other in [(a, b), (b, a)]:
            self.assertIn(link, grafts.Grafts(panel.state, panel.remote).active())
            with panel.state.connect(read_only=True) as db:
                members, _, _ = grafts.anchor(db, panel.local)
                self.assertNotIn(other.local, members.origins)
                self.assertFalse(db.execute('SELECT 1 FROM grove_member WHERE node_id=?', (other.local,)).fetchone())
                user = db.execute('SELECT approval FROM grove_graft').fetchone()
                actor = json.loads(user[0])[1]
                plan = grove_retirement.scope(panel.state, db, 'all', panel.local, actor)
                self.assertNotIn(other.local, plan['members'])
                with self.assertRaises(PeerError):
                    grove_retirement.scope(panel.state, db, other.local, panel.local, actor)
        for op in ['switch', 'provision', 'execute', 'stop', 'retirement', 'updates', 'seed']:
            with self.assertRaises(PeerError):
                await a.incoming(link, {'op': op})
        for action in ['mesh-port', 'terminal', 'grove.retirement', 'remove', 'handoff', 'config-save', 'group-run']:
            with self.assertRaises(PeerError):
                await a.incoming(link, {'op': 'work', 'action': action, 'target': a.local, 'body': {}})
        with self.assertRaises(PeerError):
            await a.incoming(link, {'op': 'work', 'action': 'catalog', 'target': b.local, 'body': {}})
        await a.manage(self.a_actor, {'action': 'switch', 'id': link, 'enabled': False})
        self.assertNotIn(link, a.active())
        self.assertIn(link, b.active())
        with self.assertRaises(PeerError):
            await a.incoming(link, {'op': 'snapshot'})
        await a.manage(self.a_actor, {'action': 'switch', 'id': link, 'enabled': True})
        self.assertIn(link, a.active())

    async def test_real_pinned_transport_and_cut(self):
        a, b = self.a.grafts, self.b.grafts
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.setblocking(False)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]
        with b.state.connect(write=True) as db:
            db.execute('UPDATE mesh_profile SET listen_port=?', (port,))
        invite = await a.manage(self.a_actor, {'action': 'invite'})
        link = invite['id']
        with patch.object(wire, 'public_host', side_effect=lambda host: '127.0.0.1' if host else None):
            answer = await b.manage(self.b_actor, {'action': 'accept', 'code': invite['code']})
            await a.manage(self.a_actor, {'action': 'confirm', 'code': answer['code']})
            self.addAsyncCleanup(a.transport.close)
            self.addAsyncCleanup(b.transport.close)
            client, _ = await asyncio.wait_for(asyncio.get_running_loop().sock_accept(listener), 3)
            self.addCleanup(client.close)
            ready = asyncio.Event()
            rejects = []
            server = asyncio.create_task(self.b.manager.accept(client, None, ready.set, lambda: rejects.append(True)))
            await asyncio.wait_for(ready.wait(), 5)
            self.assertEqual(rejects, [])
            for _ in range(30):
                if link in a.transport.channels:
                    break
                await asyncio.sleep(.02)
            self.assertIn(link, a.transport.channels)
            rows = await a.overview(self.a_actor)
            self.assertTrue(rows[0]['online'], rows)
            self.assertIn(b.local, a.targets)
            self.assertEqual((await a.directory(b.local, self.a_actor))['services'], [])
            service = register(b.state, 'docker', 'Only in B', '1' * 64, {'stop_timeout': 5}, managed=True)
            with self.b.controller.running():
                async def run(action):
                    body = {'service_id': service.id, 'service_version': service.version,
                            'request_id': grafts.token_hex(16), 'action': action}
                    await a.request(b.local, self.a_actor, 'submit', body)
                    for _ in range(50):
                        receipt = await a.request(b.local, self.a_actor, 'receipt',
                            {'service_id': service.id, 'request_id': body['request_id']})
                        if receipt['receipt']['operation']['status'] == 'succeeded':
                            return
                        await asyncio.sleep(.04)
                    self.fail(str(receipt))
                await run('start')
                await run('stop')
                await run('start')
            self.assertIn(service.id, self.b.driver.running)
            with self.assertRaises(PeerError):
                await a.transport.channels[link].call('grove.voters.v1', {})
            await b.manage(self.b_actor, {'action': 'switch', 'id': link, 'enabled': False})
            await asyncio.wait_for(server, 3)
            self.assertFalse((await a.overview(self.a_actor))[0]['online'])
            self.assertNotIn(b.local, a.targets)
            self.assertIn(service.id, self.b.driver.running)

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    @patch.object(wire.Transport, 'reconnect', lambda self: None)
    async def test_member_admin_can_cut_and_resume_at_gateway(self):
        from test_grove_voters import VoterFixture
        from spearmint.peer.pairing import configured
        with tempfile.TemporaryDirectory() as temp:
            fixture = VoterFixture(Path(temp))
            gate, member = [Local(s) for s in fixture.states[:2]]
            gate_actor, member_actor = fixture.login(), fixture.login(1)
            def connect(source, dest):
                async def call(node, method, params, **kw):
                    if node != dest.local_id:
                        raise PeerError('OFFLINE', 'Only one local route')
                    self.assertEqual(method, wire.METHOD)
                    with dest.state.connect(read_only=True) as db:
                        pair = configured(db, source.local_id)
                    return await dest.grafts.mesh(pair, params)
                source.call = call
            connect(gate, member)
            connect(member, gate)
            invite = await gate.grafts.manage(gate_actor, {'action': 'invite'})
            accepted = await self.b.grafts.manage(self.b_actor, {'action': 'accept', 'code': invite['code']})
            await gate.grafts.manage(gate_actor, {'action': 'confirm', 'code': accepted['code']})
            self.assertTrue(member.grafts.rows()[0]['enabled'])
            for on in (False, True):
                await member.grafts.manage(member_actor, {'action': 'switch', 'id': invite['id'], 'enabled': on})
                self.assertEqual(invite['id'] in gate.grafts.active(), on)
                self.assertEqual(bool(member.grafts.rows()[0]['enabled']), on)
                self.assertIn(invite['id'], self.b.grafts.active())
            gateway = gate.grafts
            body = {'op': 'work', 'action': 'catalog', 'target': member.local_id, 'principal': 'c' * 32, 'body': {}}
            self.assertEqual((await gateway.incoming(invite['id'], body))['services'], [])

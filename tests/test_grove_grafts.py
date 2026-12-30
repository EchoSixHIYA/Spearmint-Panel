"""Disposable realms. The only TCP traffic here is loopback."""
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
from unittest.mock import AsyncMock, Mock, patch

from grove_fixture import GroveFixture
from spearmint import grove_grafts as grafts, grove_retirement
from spearmint.peer import graft_transport as wire
from spearmint.peer.manager import PeerManager
from spearmint.peer.protocol import PeerError
from spearmint.peer.services import PeerServices


class GraftProtocolTest(unittest.TestCase):
    def test_two_gateways_keep_upload_limits_scoped(self):
        from spearmint.peer.protocol import encode, ProtocolError, wire_b64
        command = {'op': 'work', 'action': 'deploy.write', 'body': {'data': wire_b64(bytes(256 * 1024))}}
        params = {'op': 'relay', 'command': command, 'id': '8' * 32}
        frame = {'type': 'request', 'method': wire.METHOD, 'params': params, 'id': '7' * 32}
        encode(frame)
        command['action'] = 'catalog'
        with self.assertRaises(ProtocolError):
            encode(frame)
        command['action'] = 'deploy.write'
        command['body']['data'] = wire_b64(bytes(300 * 1024))
        with self.assertRaises(ProtocolError):
            encode(frame)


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


class GraftProtocolTest(unittest.IsolatedAsyncioTestCase):
    async def test_opposite_authenticated_handshakes_only_count_until_disconnect(self):
        for local, remote in [('a', 'b'), ('b', 'a')]:
            transport = wire.Transport(None, local, None)
            transport.bindings['link'] = ({}, {'node': remote, 'cert': wire.wire_b64(b'cert')})
            writer = Mock()
            certificate = writer.get_extra_info.return_value.getpeercert
            certificate.return_value = b'cert'
            first = Mock(closed=False, writer=writer)
            transport.channels['link'] = first
            transport.directions['link'] = 'outbound'
            certificate.return_value = b'wrong'
            with self.assertRaises(ValueError):
                await transport.serve('link', None, writer, inbound=True)
            self.assertEqual(transport.directions['link'], 'outbound')
            certificate.return_value = b'cert'
            seen = []

            async def run():
                seen.append(transport.directions['link'])

            with patch.object(wire, 'Session', return_value=Mock(writer=writer, run=AsyncMock(side_effect=run))):
                await transport.serve('link', None, writer, inbound=True)
                if 'link' in transport.channels:
                    seen.append(transport.directions['link'])
                    transport.detach('link', first)
                self.assertEqual(seen, ['both'])
                self.assertNotIn('link', transport.directions)
                await transport.serve('link', None, writer, inbound=True)
                self.assertEqual(seen[-1], 'inbound')

    def test_snapshot_observations_are_per_hop_and_expire(self):
        def report(observer, direction):
            return {'method': 'direct', 'observer_node_id': observer, 'remaining_seconds': 5,
                    'dial_direction': direction}
        a, b, c = ['spm1-' + x * 64 for x in 'abc']
        statuses = [
            {'node_id': b, 'status': 'online', 'initiator_node_id': b, 'observations': [report(c, 'inbound')]},
            {'node_id': c, 'status': 'online', 'path': [a, b, c], 'observations': [report(b, 'outbound')]},
        ]
        owner = SimpleNamespace(local=a, remote=SimpleNamespace(statuses=lambda: statuses))
        def snapshot():
            return grafts.Grafts.snapshot(owner, SimpleNamespace(origins=[a, b, c]), {})
        self.assertEqual(snapshot()['nodes'][2]['path_directions'], ['inbound', 'outbound'])
        statuses[1]['observations'][0]['dial_direction'] = 'inbound'
        self.assertEqual(snapshot()['nodes'][2]['path_directions'], ['inbound', None])
        statuses[1]['observations'][0]['remaining_seconds'] = 0
        self.assertEqual(snapshot()['nodes'][2]['path_directions'], ['inbound', 'outbound'])
        statuses[0]['observations'][0]['method'] = 'local'
        self.assertEqual(snapshot()['nodes'][2]['path_directions'], ['inbound', None])
        statuses[1]['status'] = 'unreachable'
        self.assertEqual(snapshot()['nodes'][2]['path_directions'], [])

    def test_legacy_and_invalid_directions_cannot_shift_across_a_bridge(self):
        a, b, c = ['spm1-' + x * 64 for x in 'abc']
        nodes = [{'node_id': b, 'profile': {}, 'path': [b]},
                 {'node_id': c, 'profile': {}, 'path': [b, c]}]
        result = {'nodes': nodes, 'connection': 'e' * 32}
        other = {'node': b, 'realm': 'grv1-b', 'name': 'B'}
        def directions():
            return grafts.Routes.project(result, other, [a], None, 'f' * 32)[1]['path_directions']
        self.assertEqual(directions(), [None, None])
        result['bridge_direction'] = 'outbound'
        for bad in (['both', 'inbound'], 'inbound', [{}], ['bad']):
            nodes[1]['path_directions'] = bad
            self.assertEqual(directions(), ['outbound', None])
        nodes[1]['path_directions'] = ['both']
        self.assertEqual(directions(), ['outbound', 'both'])


class GraftTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        self.base = base
        for digit in 'ab':
            self.add_panel(digit)

    def add_panel(self, digit):
        base = self.base
        root = base / digit
        root.mkdir()
        fixture = GroveFixture(root, realm_digit=digit, member_origins={0: 'https://127.0.0.1:8765'})
        setattr(self, digit + '_fixture', fixture)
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
        a.transport.channels[link] = SimpleNamespace(connection_id='f' * 32, closed=False)
        for op in ['switch', 'remove', 'removal-status', 'provision', 'execute', 'stop', 'retirement', 'updates', 'seed']:
            with self.assertRaises(PeerError):
                await a.incoming(link, {'op': op}, 'f' * 32)
        for action in ['mesh-port', 'terminal', 'grove.retirement', 'profile.rename', 'deploy.retirement', 'group-run', 'grove.rename', 'setup.voters']:
            with self.assertRaises(PeerError):
                await a.incoming(link, {'op': 'work', 'action': action, 'target': a.local, 'principal': 'e'*32, 'body': {}}, 'f'*32)
        with self.assertRaises(PeerError):
            await a.incoming(link, {'op': 'work', 'action': 'catalog', 'target': b.local, 'body': {}}, 'f'*32)
        del a.transport.channels[link]
        await a.manage(self.a_actor, {'action': 'switch', 'id': link, 'enabled': False})
        self.assertNotIn(link, a.active())
        self.assertIn(link, b.active())
        with self.assertRaises(PeerError):
            await a.incoming(link, {'op': 'snapshot'})
        await a.manage(self.a_actor, {'action': 'switch', 'id': link, 'enabled': True})
        self.assertIn(link, a.active())

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    @patch.object(wire.Transport, 'reconnect', lambda self: None)
    async def test_legacy_pair_requires_new_signed_consent(self):
        from spearmint import grove
        from spearmint.peer.protocol import wire_b64
        a, b = self.a.grafts, self.b.grafts
        invite = await a.manage(self.a_actor, {'action': 'invite'})
        link = invite['id']
        answer = await b.manage(self.b_actor, {'action': 'accept', 'code': invite['code']})
        await a.manage(self.a_actor, {'action': 'confirm', 'code': answer['code']})

        def legacy(state, code, reply=''):
            data = wire.inspect_code(code)
            cert = data.pop('cert')
            del data['management']
            data['reply_to'] = reply
            proof = grove.signed(wire.DOMAIN, data, state.signing_key())
            return 'SPG1.' + wire_b64(grove.encoded({'cert': cert, 'proof': proof}))

        first = legacy(a.state, invite['code'])
        second = legacy(b.state, answer['code'], wire.digest(first))
        with self.assertRaises(PeerError):
            wire.inspect_code(first.replace('SPG1.', 'SPG2.'), fresh=False)
        with self.assertRaises(PeerError):
            wire.inspect_code(first)
        with a.state.connect(write=True) as db:
            db.execute('UPDATE grove_graft SET own_code=?,peer_code=? WHERE id=?', (first, second, link))
        self.assertIn(link, a.active())
        channel = '7' * 32
        a.transport.channels[link] = SimpleNamespace(connection_id=channel, closed=False)
        params = {'op': 'work', 'action': 'catalog', 'target': a.local, 'principal': 'c' * 32, 'body': {}}
        self.assertTrue((await a.incoming(link, params, channel))['catalog_controls_only'])
        for action in ('terminal.open', 'deploy.begin', 'edit', 'profile'):
            with self.assertRaises(PeerError):
                await a.incoming(link, {**params, 'action': action}, channel)
        with self.assertRaises(PeerError):
            await a.incoming(link, {**params, 'via': [['3' * 32, '4' * 32]]}, channel)
        del a.transport.channels[link]
        await a.manage(self.a_actor, {'action': 'switch', 'id': link, 'enabled': False})
        await a.manage(self.a_actor, {'action': 'remove', 'id': link})
        self.assertEqual(a.rows(False), [])
        self.assertIn(link, b.active())

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    @patch.object(wire.Transport, 'reconnect', lambda self: None)
    async def test_remove_only_selected_pairing_and_reject_replay(self):
        a, b = self.a.grafts, self.b.grafts

        async def pair():
            invite = await a.manage(self.a_actor, {'action': 'invite'})
            answer = await b.manage(self.b_actor, {'action': 'accept', 'code': invite['code']})
            await a.manage(self.a_actor, {'action': 'confirm', 'code': answer['code']})
            return invite

        old = await pair()
        link = old['id']
        for panel, actor in ((a, self.a_actor), (b, self.b_actor)):
            await panel.manage(actor, {'action': 'switch', 'id': link, 'enabled': False})
        current = await pair()
        for invalid in (None, [], '0' * 32):
            with self.assertRaises(PeerError):
                await a.manage(self.a_actor, {'action': 'remove', 'id': invalid})
        for _ in range(2):
            await a.manage(self.a_actor, {'action': 'remove', 'id': link})
        self.assertEqual({r['id'] for r in a.rows(False)}, {current['id']})
        self.assertEqual({r['id'] for r in b.rows(False)}, {link, current['id']})
        self.assertEqual(set(grafts.Grafts(a.state, a.remote).active()), {current['id']})
        with a.state.connect(read_only=True) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM audit WHERE event='grove.graft.remove' AND target=?",
                                        (link,)).fetchone()[0], 1)
        with self.assertRaises(PeerError):
            await a.manage(self.a_actor, {'action': 'switch', 'id': link, 'enabled': True})
        await b.manage(self.b_actor, {'action': 'remove', 'id': link})
        await b.manage(self.b_actor, {'action': 'remove', 'id': current['id']})
        with self.assertRaises(PeerError):
            await b.manage(self.b_actor, {'action': 'accept', 'code': old['code']})
        self.assertEqual(b.rows(False), [])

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
            self.assertEqual(next(n for n in rows[0]['nodes'] if n['node_id'] == b.local)['graft']['dial_from'],
                             {a.local: 'outbound'})
            reverse = (await b.overview(self.b_actor))[0]['nodes']
            self.assertEqual(next(n for n in reverse if n['node_id'] == a.local)['graft']['dial_from'],
                             {b.local: 'inbound'})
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
            self.assertNotIn(link, b.transport.directions)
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
            channel = '8' * 32
            gateway.transport.channels[invite['id']] = SimpleNamespace(connection_id=channel, closed=False)
            self.assertEqual((await gateway.incoming(invite['id'], body, channel))['services'], [])

            # Ingress and egress are different members of the middle Grove.
            self.add_panel('c')
            outbound = await member.grafts.manage(member_actor, {'action': 'invite'})
            response = await self.c.grafts.manage(self.c_actor, {'action': 'accept', 'code': outbound['code']})
            await member.grafts.manage(member_actor, {'action': 'confirm', 'code': response['code']})
            route = outbound['id']
            onward = '6' * 32

            async def send(method, params):
                self.assertEqual(method, wire.METHOD)
                return await self.c.grafts.incoming(route, params, onward)

            gate.statuses = lambda: [{'node_id': member.local_id, 'status': 'online',
                                      'dial_direction': 'inbound', 'path': [gate.local_id, member.local_id]}]
            member.grafts.transport.directions[route] = 'outbound'
            member.grafts.transport.channels[route] = SimpleNamespace(
                connection_id=onward, closed=False, call=send, rtt_ms=2)
            self.c.grafts.transport.channels[route] = SimpleNamespace(connection_id=onward, closed=False)
            snapshot = await gateway.incoming(invite['id'], {'op': 'snapshot',
                'visited': [self.b_fixture.realm['id']]}, channel)
            node = next(n for n in snapshot['nodes'] if n['node_id'] == self.c.local_id)
            self.assertEqual(node['via'], [[route, onward]])
            self.assertEqual(node['path_directions'], ['inbound', 'outbound'])
            self.assertEqual(node['path'], [gate.local_id, member.local_id, self.c.local_id])
            command = {**body, 'via': node['via'], 'target': self.c.local_id}
            self.assertEqual((await gateway.incoming(invite['id'], command, channel))['services'], [])
            del member.grafts.transport.channels[route]
            with self.assertRaises(PeerError):
                await gateway.incoming(invite['id'], command, channel)

    async def connect(self, sender, receiver, operator, partner):
        listener = socket.socket()
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        listener.setblocking(False)
        self.addCleanup(listener.close)
        with receiver.state.connect(write=True) as db:
            db.execute('UPDATE mesh_profile SET listen_port=?', (listener.getsockname()[1],))
        # Only one end is publicly reachable. Limit all socket traffic to loopback.
        with patch.object(wire, 'public_host', lambda host: None):
            invite = await sender.grafts.manage(operator, {'action': 'invite'})
        link = invite['id']
        answer = await receiver.grafts.manage(partner, {'action': 'accept', 'code': invite['code']})
        await sender.grafts.manage(operator, {'action': 'confirm', 'code': answer['code']})
        self.addAsyncCleanup(sender.grafts.transport.close)
        self.addAsyncCleanup(receiver.grafts.transport.close)
        client, _ = await asyncio.wait_for(asyncio.get_running_loop().sock_accept(listener), 5)
        self.addCleanup(client.close)
        ready = asyncio.Event()
        server = asyncio.create_task(receiver.manager.accept(client, None, ready.set, lambda: None))
        self.addCleanup(server.cancel)
        await asyncio.wait_for(ready.wait(), 5)
        for _ in range(60):
            if link in sender.grafts.transport.channels and link in receiver.grafts.transport.channels:
                return link
            await asyncio.sleep(.02)
        self.fail('Missing graft transport')

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    async def test_chain_management_and_channel_cleanup(self):
        await self.chain_cleanup('switch')

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    async def test_chain_cleanup_on_removal(self):
        await self.chain_cleanup('remove')

    async def chain_cleanup(self, action):
        from hashlib import sha256
        from spearmint import grove_metadata, grove, grove_founding, terminal_service
        from spearmint.peer.service_setup import ServiceSetup
        from spearmint.service_deployment import ServiceDeployments, BULK_CHUNK
        from spearmint.peer.protocol import wire_b64
        self.add_panel('c')
        a, b, c = self.a, self.b, self.c
        ab = await self.connect(a, b, self.a_actor, self.b_actor)
        await self.connect(b, c, self.b_actor, self.c_actor)
        c.terminals = terminal_service.TerminalService(c.state, c.local_id)
        c.service_setup = ServiceSetup(c.state, c.local_id, None)
        c.service_deployments = ServiceDeployments(c.state, c.local_id, c.controller, None)
        self.addCleanup(c.terminals.shutdown)
        name = {'name': 'Work', 'realm': self.c_fixture.realm['id'], 'previous': self.c_fixture.realm['name']}
        with self.assertRaises(PeerError):
            grove_metadata.rename(c.state, self.a_actor, name)
        grove_metadata.rename(c.state, self.c_actor, name)
        self.assertEqual(grove.describe(c.state)['realm']['name'], 'Work')
        with c.state.connect(read_only=True) as db:
            self.assertEqual(grove_founding.directory(db)[0]['name'], 'Work')
            document = json.loads(grove_metadata.name_record(db, name['realm'])['envelope'])
            self.assertEqual(grove.realm_data(db.execute('SELECT * FROM grove_realm').fetchone()), self.c_fixture.realm)
        grove_metadata.merge(self.c_fixture.states[1], name['realm'], [['name', document]])
        self.assertEqual(grove.describe(self.c_fixture.states[1])['realm']['name'], 'Work')
        views = await a.grafts.overview(self.a_actor)
        node = next(n for n in views[0]['nodes'] if n['node_id'] == c.local_id)
        self.assertEqual(node['path'], [a.local_id, b.local_id, c.local_id])
        self.assertEqual(node['graft']['dial_from'], {b.local_id: 'outbound'})
        self.assertEqual(node['graft']['depth'], 2)
        self.assertEqual(node['graft']['name'], 'Work')
        self.assertFalse((await a.grafts.directory(c.local_id, self.a_actor))['catalog_controls_only'])

        async def call(action, body):
            return await a.grafts.request(c.local_id, self.a_actor, action, body)
        for op in ['grove.rename', 'voters', 'seed', 'switch', 'retirement', 'deploy.update', 'mesh-port']:
            with self.assertRaises(PeerError):
                await call(op, {})
        self.assertIn('kinds', await call('setup.kinds', {}))
        c.controller.drivers['process'] = c.driver
        registered = await call('setup.create', {'name': 'Command test', 'command': 'echo original'})
        sid = registered['service']['id']
        saved = await call('deploy.edit-command', {'service_id': sid, 'version': 1, 'command': 'echo changed'})
        self.assertEqual(saved['version'], 2)
        self.assertEqual(c.service_deployments.service(sid).spec['command'], 'echo changed')
        self.assertFalse(c.driver.actions)
        await call('profile', {'note': 'test', 'icon': 'monitor', 'node_type': 'pc'})
        self.assertEqual(grove_metadata.profiles(c.state)[c.local_id]['note'], 'test')
        data = b'Z' * BULK_CHUNK
        digest = sha256(data).hexdigest()
        job = '8' * 32
        await call('deploy.begin', {'job': job, 'kind': 'package', 'name': 'Upload', 'command': 'echo test',
            'service_id': None, 'version': None, 'filename': 'app.zip', 'size': len(data), 'sha256': digest})
        result = await call('deploy.write', {'job': job, 'data': wire_b64(data), 'sha256': digest, 'offset': 0})
        self.assertEqual(result['received_bytes'], len(data))
        await b.grafts.overview(self.b_actor)
        term = {'session': '2'*32, 'owner': '3'*32, 'data': {'columns': 80, 'rows': 24}}
        await call('terminal.open', term)
        other = {**term, 'session': '5'*32}
        await b.grafts.request(c.local_id, self.b_actor, 'terminal.open', other)
        files = {**term, 'data': {'operation': 'list', 'path': str(self.base)}}
        await call('terminal.files', files)
        await a.grafts.manage(self.a_actor, {'action': action, 'id': ab, 'enabled': False})
        with self.assertRaises(PeerError):
            await call('terminal.files', files)
        for _ in range(120):
            if c.service_deployments.load(job)['status'] == 'cancelled':
                break
            await asyncio.sleep(.05)
        self.assertEqual(set(c.terminals.sessions), {other['session']})
        self.assertEqual(c.service_deployments.load(job)['status'], 'cancelled')
        await b.grafts.request(c.local_id, self.b_actor, 'terminal.close', {**other, 'data': {}})

    @patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None)
    async def test_triangle_and_failover(self):
        self.add_panel('c')
        a, b, c = self.a, self.b, self.c
        await self.connect(a, b, self.a_actor, self.b_actor)
        await self.connect(b, c, self.b_actor, self.c_actor)
        ac = await self.connect(a, c, self.a_actor, self.c_actor)
        views = await a.grafts.overview(self.a_actor)
        all_ids = [node['node_id'] for v in views for node in v['nodes']]
        self.assertEqual(len(all_ids), len(set(all_ids)))
        self.assertNotIn(a.local_id, all_ids)
        self.assertEqual(a.grafts.targets[c.local_id]['link'], ac)
        old = a.grafts.targets[c.local_id]['connection']
        await a.grafts.manage(self.a_actor, {'action': 'switch', 'id': ac, 'enabled': False})
        await a.grafts.overview(self.a_actor)
        self.assertEqual(len(a.grafts.targets[c.local_id]['via']), 1)
        with self.assertRaises(PeerError):
            await a.grafts.request(c.local_id, self.a_actor, 'catalog', {}, old)

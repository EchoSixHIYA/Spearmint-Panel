"""Per-destination LAN selection and live migration, using only isolated peers."""
import asyncio
from ipaddress import ip_network
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from spearmint.peer import lan_egress as nic
from spearmint.peer.lan import LanDiscovery
from spearmint.peer.relay import Circuit, Relay
from test_mesh_direction import manager, link
from test_grove_voters import VoterFixture
from test_mesh_mobility import transport


A, B = '192.168.1.10', '192.168.1.11'
X, Y = '192.168.1.12', '192.168.1.13'
NET = ip_network('192.168.1.0/24')


class Selection(unittest.IsolatedAsyncioTestCase):
    def test_stability_loss_expiry_and_hold(self):
        p = nic.Comparison(X, (A, B))
        p.record(1, {A: 10, B: 9}, A)
        p.record(2, {A: 1500, B: 10}, A)
        p.record(3, {A: 12, B: 10}, A)
        self.assertIsNone(p.move_to(A, 3))
        p.record(4, {A: None, B: 12}, A)
        self.assertIsNone(p.move_to(A, 4))
        p.record(5, {A: None, B: 14}, A)
        self.assertEqual(p.move_to(A, 5), B)
        self.assertEqual(p.status(5)['samples'][0]['lost'], 2)
        p.hold_until = 50
        for i in range(6, 16):
            p.record(i, {A: 4, B: 100}, B)
        self.assertIsNone(p.move_to(B, 16))
        p.record(51, {A: 4, B: 100}, B)
        self.assertEqual(p.move_to(B, 51), A)
        self.assertIsNone(p.source(200))
        p.record(201, {A: None, B: None}, None)
        self.assertIsNone(p.source(201))
        p.failure(A, 201)
        self.assertEqual(p.source(202), B)
        self.assertIsNone(p.source(240))

    async def test_distinct_choices_reach_the_real_dialer_and_manual_pins_are_excluded(self):
        owner = manager('a')
        owner.lan.configure({A: NET, B: NET}, 0)
        owner.use_system_egress = True
        owner.automatic_members = {'x', 'y'}
        actual = {}

        async def opening(source, ip, port, **kwargs):
            actual[ip] = source
            return None, None

        async def finish(_, writer, pair, release, **kwargs):
            release()
            owner.admitted.pop(pair.node_id)

        owner.use_connection = finish
        with patch.object(nic, 'open_bound', side_effect=opening), patch.object(
                nic, 'echo', side_effect=lambda src, dst: 3 if (src, dst) in ((B, X), (A, Y)) else 100):
            for node, address in (('x', X), ('y', Y)):
                pair = SimpleNamespace(node_id=node, legacy=False, ingress_only=False, fixed_source_ip=None, host=node)
                owner.admitted[node] = pair
                owner.endpoints[node] = ((address, 8766),)
                await owner.dial(pair, None)
        self.assertEqual(actual, {X: B, Y: A})
        self.assertEqual(owner.handshakes, 0)
        self.assertIsNone(owner.egress_for(pair, '8.8.8.8'))
        owner.manual_address = True
        self.assertIsNone(owner.egress_for(pair, Y))
        owner.manual_address = False
        owner.automatic_members.clear()
        self.assertIsNone(owner.egress_for(pair, Y))

    async def test_dhcp_cancels_stale_comparison_and_unknown_target_uses_system_route(self):
        observer = LanDiscovery()
        observer.configure({A: NET, B: NET}, 0)
        selector = nic.Egress()
        path = selector.configure('b', X, observer)
        task = selector.schedule('b', path, A, AsyncMock(return_value=12))
        self.assertIs(selector.schedule('b', path, A), task)
        observer.configure({A: NET}, 1)
        self.assertIsNone(selector.configure('b', X, observer))
        await asyncio.gather(task, return_exceptions=True)
        self.assertTrue(task.cancelled())
        self.assertFalse(selector.tasks)
        observer.configure({A: NET, B: NET}, 2)
        self.assertIsNone(selector.configure('b', '192.168.1.255', observer))
        self.assertIsNone(selector.configure('b', A, observer))
        self.assertIsNone(selector.configure('b', '192.168.88.2', observer))

    async def test_filtered_echo_uses_separate_authenticated_samples(self):
        selector = nic.Egress()
        path = nic.Comparison(X, (A, B))
        with patch.object(nic, 'echo', return_value=None):
            await selector.sample(path, A)
            await selector.sample(path, A)
        self.assertIsNone(path.move_to(A, path.sampled))
        for _ in range(3):
            await selector.sample(path, A, AsyncMock(side_effect=[140, 20]))
        self.assertEqual(path.move_to(A, path.sampled), B)
        status = path.status(path.sampled)
        self.assertEqual(status['method'], 'tls')
        self.assertEqual(status['samples'][0]['sent'], 3)
        self.assertEqual(status['samples'][0]['lost'], 0)

    async def test_old_peer_and_busy_relay_do_not_trigger_a_move(self):
        m = manager('a')
        m.use_system_egress = True
        m.lan.configure({A: NET, B: NET}, 0)
        m.automatic_members.add('b')
        old = link(m, 'b', outgoing=True)
        old.local_ip, old.address, old.lan = A, X, True
        old.session.last_workload = -100
        old.pair.ingress_only, old.pair.fixed_source_ip = False, None
        m.endpoints['b'] = ((X, 8766),)
        path = m.egress_for(old.pair, X)
        for i in range(3):
            path.record(i, {A: 200, B: 5}, A)
        self.assertIsNone(m.compare_egress(old.pair, old, None, 3))
        old.capabilities |= {nic.CAPABILITY}
        circuit = Circuit('id', (), None, old, None)
        circuit.ready.set()
        circuit.last_wire = time.monotonic() - 10
        relay = SimpleNamespace(circuits={'id': circuit})
        m.relay_busy = lambda item: Relay.link_busy(relay, item)
        circuit.previous.sent = 1
        self.assertIsNone(m.compare_egress(old.pair, old, None, 4))
        circuit.previous.acked = 0
        self.assertEqual(m.compare_egress(old.pair, old, None, 5), ((X, 8766), B))
        old.session.pending = {'rpc': 1}
        self.assertIsNone(m.compare_egress(old.pair, old, None, 6))
        old.session.pending.clear()
        reader = AsyncMock()
        reader.readexactly.return_value = b'stale'
        writer = Mock(drain=AsyncMock())
        self.assertFalse(await m.agree_move(old, reader, writer))
        self.assertIs(m.neighbors['b'], old)


class LiveEgress(unittest.TestCase):
    def test_authenticated_probe_and_move(self):
        with TemporaryDirectory() as directory:
            fixture = VoterFixture(Path(directory))
            server = transport(fixture.states[0])
            client = transport(fixture.new)
            with patch('spearmint.peer.manager.on_link', return_value=True):
                asyncio.run(self.exercise(client, server))

    async def exercise(self, client, server):
        node = server.local_id
        pair = client.admitted[node]
        tls = client.contexts(pair)[1]
        server_tls = server.contexts(server.admitted[client.local_id])[0]
        listener = server._open_listener('127.0.0.1', 0)
        endpoint = listener.getsockname()
        client.lan.endpoint = Mock(return_value=endpoint)
        client.endpoints[node] = (endpoint,)
        tasks = [asyncio.create_task(server.listen(listener, server_tls))]

        async def dial(move=False):
            reader, writer = await asyncio.open_connection(*endpoint, ssl=tls, server_hostname=pair.host)
            try:
                await client.use_connection(reader, writer, pair, Mock(), dialed_endpoint=endpoint, move=move)
            finally:
                writer.close()

        async def connected(index):
            async with asyncio.timeout(5):
                while client.established.get(node, 0) < index or server.established.get(client.local_id, 0) < index:
                    for task in (tasks[0], tasks[-1]):
                        if task.done():
                            await task
                            self.fail('Connection unexpectedly closed')
                    await asyncio.sleep(.01)
            return client.neighbors[node]

        try:
            tasks.append(asyncio.create_task(dial()))
            old = await connected(1)
            self.assertIn(nic.CAPABILITY, old.capabilities)
            elapsed = await client.measure_mesh(old, endpoint, tls, '127.0.0.1')
            self.assertIsNotNone(elapsed)
            self.assertIs(client.neighbors[node], old)
            self.assertEqual(server.established[client.local_id], 1)
            self.assertEqual(await client.call('peer.ping', {}, node_id=node), {'status': 'ok'})
            old.session.last_workload -= 5
            server.neighbors[client.local_id].session.last_workload -= 5
            tasks.append(asyncio.create_task(dial(move=True)))
            replacement = await connected(2)
            self.assertIsNot(old, replacement)
            self.assertEqual(replacement.generation, server.neighbors[client.local_id].generation)
            self.assertEqual(await client.call('peer.ping', {}, node_id=node), {'status': 'ok'})
        finally:
            await client.stop_tasks(tasks)

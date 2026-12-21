"""Multiple real pinned sockets, with disposable local Mesh peers on each side."""
import asyncio
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from spearmint import grove_grafts
from spearmint.peer import graft_transport as wire
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError
from test_grove_grafts import Local
from test_grove_voters import VoterFixture


class AccessTest(unittest.IsolatedAsyncioTestCase):
    async def wait_for(self, predicate):
        for _ in range(160):
            if predicate():
                return
            await asyncio.sleep(.05)
        self.fail('Timed out waiting for pinned paths')

    async def test_redundant_paths_after_one_pairing(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        tasks = set()
        peers = {}
        offline = set()
        self.enterContext(patch.object(wire, 'public_host', lambda host: '127.0.0.1' if host else None))

        async def listen(panel, sock):
            while True:
                client, _ = await asyncio.get_running_loop().sock_accept(sock)
                self.addCleanup(client.close)
                task = asyncio.create_task(panel.manager.accept(client, None, lambda: None, lambda: None))
                tasks.add(task)
                task.add_done_callback(tasks.discard)

        async def close():
            for panel in peers.values():
                await panel.grafts.transport.close()
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            for panel in peers.values():
                await asyncio.gather(*panel.grafts.cleanups, return_exceptions=True)

        def side(digit):
            root = Path(folder.name, digit)
            root.mkdir()
            fixture = VoterFixture(root, realm_digit=digit)
            panels = [Local(state) for state in fixture.states[:2]]
            for panel in panels:
                peers[panel.local_id] = panel
                listener = socket.socket()
                listener.bind(('127.0.0.1', 0))
                listener.listen()
                listener.setblocking(False)
                self.addCleanup(listener.close)
                with panel.state.connect(write=True) as db:
                    db.execute('UPDATE mesh_profile SET listen_port=?', (listener.getsockname()[1],))
                tasks.add(asyncio.create_task(listen(panel, listener)))

                async def call(node, method, params, source=panel, **kwargs):
                    if node not in peers or node in offline or source.local_id in offline:
                        raise PeerError('OFFLINE', 'Test partition')
                    self.assertEqual(method, wire.METHOD)
                    target = peers[node]
                    with target.state.connect(read_only=True) as db:
                        pair = configured(db, source.local_id)
                    self.assertIsNotNone(pair)
                    return await target.grafts.mesh(pair, params)
                panel.call = call
                panel.statuses = lambda p=panel: [{'node_id': n.local_id, 'status': 'online',
                    'path': [p.local_id, n.local_id]} for n in panels if n != p and n.local_id not in offline]
            return panels[0].grafts, panels[1].grafts, fixture.login(), fixture.login(1)

        a, spare, owner, admin = side('a')
        b, backup, other, backup_admin = side('b')
        self.addAsyncCleanup(close)
        invite = await a.manage(owner, {'action': 'invite'})
        link = invite['id']
        answer = await b.manage(other, {'action': 'accept', 'code': invite['code']})
        await a.manage(owner, {'action': 'confirm', 'code': answer['code']})
        await self.wait_for(lambda: link in a.transport.channels and link in b.transport.channels)
        await asyncio.sleep(.15)
        cmd = {'action': 'access', 'id': link, 'version': 0, 'nodes': [spare.local]}
        for nodes in [[b.local], [spare.local] * 2, [a.local], ['invalid']]:
            with self.assertRaises(PeerError):
                await a.manage(owner, {**cmd, 'nodes': nodes})
        await spare.manage(admin, cmd)
        await self.wait_for(lambda: len(b.transport.channels) == 2)
        await b.manage(other, {**cmd, 'nodes': [backup.local]})
        await self.wait_for(lambda: all(len(n.transport.channels) == 2 for n in (a, spare, b, backup)))
        await asyncio.sleep(.15)
        with self.assertRaises(PeerError):
            await a.manage(owner, cmd)
        docs, _ = spare.documents(link)
        with self.assertRaises(PeerError):
            await spare.accept_access(link, docs['own_code'])
        bad = {**docs['peer_code'], 'signature': 'invalid'}
        with self.assertRaises(PeerError):
            await spare.accept_access(link, bad)
        self.assertEqual(set(spare.active()), set(grove_grafts.Grafts(spare.state, spare.remote).active()))
        self.assertEqual(len(spare.active()), 2)
        views = await a.overview(owner)
        self.assertEqual(len(views), 1)
        self.assertEqual(views[0]['id'], link)
        self.assertEqual(sum(p['online'] for p in views[0]['paths']), 4)
        self.assertEqual(len({n['node_id'] for n in views[0]['nodes']}), len(views[0]['nodes']))
        old = a.targets[backup.local]['connection']
        # Lose the original gateway on each side; only the backup-to-backup socket survives.
        offline.update((a.local, b.local))
        await a.transport.close()
        await b.transport.close()
        await self.wait_for(lambda: len(spare.transport.channels) == len(backup.transport.channels) == 1)
        view, = await spare.overview(admin)
        self.assertEqual((view['id'], view['gateway'], view['remote']), (link, spare.local, backup.local))
        self.assertEqual((await spare.directory(backup.local, admin))['services'], [])
        with self.assertRaises(PeerError):
            await spare.request(backup.local, admin, 'catalog', {}, old)
        await spare.manage(admin, {'action': 'switch', 'id': link, 'enabled': False})
        await self.wait_for(lambda: not backup.transport.channels)
        self.assertFalse(spare.active())
        offline.clear()
        await a.reconcile_access()
        self.assertFalse(a.active())
        await spare.manage(admin, {'action': 'switch', 'id': link, 'enabled': True})
        await a.refresh_access()
        await b.refresh_access()
        await self.wait_for(lambda: all(len(n.transport.channels) == 2 for n in (a, spare, b, backup)))
        await asyncio.sleep(.15)
        self.assertEqual((await spare.overview(admin))[0]['remote'], backup.local)
        await a.manage(owner, {**cmd, 'version': 1, 'nodes': []})
        await self.wait_for(lambda: not spare.transport.channels and len(backup.transport.channels) == 1)
        self.assertFalse(spare.active())
        self.assertFalse(b.receive_access(link, {'peer_code': docs['own_code']}))
        self.assertEqual(len(b.active()), 1)
        await a.manage(owner, {'action': 'switch', 'enabled': False, 'id': link})
        await self.wait_for(lambda: all(not n.transport.channels for n in (a, spare, b, backup)))
        self.assertFalse(a.active())
        self.assertFalse(spare.active())

        # Removing an active relationship at a secondary panel cuts every path
        # on its side, with no authority to erase the other Grove's records.
        await a.manage(owner, {'action': 'switch', 'enabled': True, 'id': link})
        await self.wait_for(lambda: len(a.transport.channels) == 2)
        record, = a.rows(False)
        realm = record['realm']
        with spare.state.connect(read_only=True) as db:
            pair = configured(db, a.local)
        with self.assertRaises(PeerError):
            await spare.mesh(pair, {'op': 'remove', 'id': link, 'realm': realm, 'proof': None})
        with self.assertRaises(PeerError):
            await spare.mesh(pair, {'op': 'remove', 'id': link, 'realm': 'other', 'proof': a.authorize(owner)})
        self.assertFalse(a.apply_removals(realm, {link: {spare.local, b.local}}))
        self.assertTrue(spare.rows(False))
        await backup.manage(backup_admin, {'action': 'remove', 'id': link})
        await self.wait_for(lambda: all(not n.transport.channels for n in (a, spare, b, backup)))
        for panel in (b, backup):
            self.assertFalse(panel.rows(False))
            self.assertFalse(panel.active())
            with panel.state.connect(read_only=True) as db:
                self.assertFalse(db.execute('SELECT 1 FROM grove_graft_access WHERE parent=?', (link,)).fetchone())
        self.assertTrue(a.active())

        # The offline replica missed the deletion. It must catch up without
        # a new login and must reject even a valid delayed provision.
        offline.add(spare.local)
        result = await a.manage(owner, {'action': 'remove', 'id': link})
        self.assertGreater(result['unsynced'], 0)
        self.assertTrue(spare.rows(False))
        offline.clear()
        await spare.reconcile_removals()
        self.assertFalse(spare.rows(False))
        with self.assertRaises(PeerError):
            await spare.mesh(pair, {'op': 'provision', 'record': record, 'proof': a.authorize(owner)})
        self.assertFalse(grove_grafts.Grafts(spare.state, spare.remote).rows(False))

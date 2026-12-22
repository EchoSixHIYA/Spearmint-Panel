import asyncio
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from spearmint import grove_authorization, grove_updates, update_release
from spearmint.peer.protocol import PeerError, wire_b64


class UpdateDiscoveryTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        public_key = patch.object(update_release, 'RELEASE_PUBLIC_KEY', self.key.public_key().public_bytes_raw())
        public_key.start()
        self.addCleanup(public_key.stop)
        self.previous = self.release(1)
        self.latest = self.release(2)
        self.updates = grove_updates.UpdateCoordinator.__new__(grove_updates.UpdateCoordinator)
        self.updates.local_id = 'local'
        self.identity = ['realm', 'user', 1, 0, 0]
        self.updates.group_directory = Mock(return_value=self.directory('local', 'peer-a', 'peer-b', 'peer-c'))
        self.updates.github_checked = grove_updates.time.monotonic()
        self.updates.github_catalog = self.previous
        self.updates.check_task = None
        self.updates.catalog = None
        self.updates.cached_seed_release = Mock(return_value=None)
        self.updates.cached_group_release = Mock(return_value=None)
        self.updates.remote = SimpleNamespace(work=AsyncMock(return_value=['local', 'peer-a', 'peer-b']))
        self.updates.group_version_check_at = 0.0
        self.updates.group_version_cursor = 0

    def directory(self, *nodes, realm='realm'):
        return grove_updates.GroveMembers(realm, dict.fromkeys(nodes, 'https://example.org'))

    def test_cache_uses_release_and_readers_instead_of_file_age(self):
        panel = self.updates
        panel.seed_archives = {}
        panel.latest_cached_release = Mock(return_value=self.latest)
        panel.signed_record = Mock(return_value=None)
        panel.protected_archives = Mock(return_value={'b' * 64})
        with TemporaryDirectory() as temp:
            panel.root = Path(temp)
            for name in ['a' * 64, 'b' * 64, 'c' * 64, 'manual']:
                (panel.root / (name + '.archive')).touch()
            panel.cleanup_cache()
            self.assertEqual({p.stem for p in panel.root.iterdir()}, {'a' * 64, 'b' * 64, 'manual'})

    def release(self, sequence):
        index = {
            'sequence': sequence, 'tag': f'v0.4.0-preview.{sequence}', 'version': '0.4.0',
            'commit': f'{sequence:040x}', 'schema': 30,
            'packages': {target: {'sha256': 'a' * 64, 'size': 123} for target in update_release.TARGETS},
        }
        signature = wire_b64(self.key.sign(update_release.signed_bytes(index)))
        packages = {target: {**asset, 'id': 1} for target, asset in index['packages'].items()}
        return update_release.Release.model_validate({**index, 'packages': packages, 'signature': signature})

    async def test_first_manual_check_refreshes_a_recent_catalog(self):
        with patch.object(update_release, 'latest_release', return_value=self.latest) as github:
            self.assertEqual(await self.updates.discover_release(), (self.previous, 'github'))
            result = await self.updates.find_release()
        github.assert_called_once_with()
        self.assertEqual(result, {'source': 'github', 'release': self.latest.model_dump()})
        self.assertEqual(self.updates.catalog, self.latest)

    async def test_concurrent_checks_share_a_github_refresh(self):
        with patch.object(update_release, 'latest_release', return_value=self.latest) as github:
            first, second = await asyncio.gather(self.updates.find_release(), self.updates.find_release())
        github.assert_called_once_with()
        self.assertEqual(first, second)
        self.assertEqual(first['release'], self.latest.model_dump())

    async def test_waits_for_new_catalog_when_github_is_unreachable(self):
        async def ask(node, params):
            if node == 'peer-a':
                return {'pending': False, 'release': self.previous.model_dump()}
            if params.get('refresh'):
                return {'pending': True, 'release': self.previous.model_dump()}
            return {'pending': False, 'release': self.latest.model_dump()}

        self.updates.ask = AsyncMock(side_effect=ask)
        with patch.object(update_release, 'latest_release', side_effect=OSError), \
                patch.object(grove_updates.asyncio, 'sleep', new_callable=AsyncMock):
            result = await self.updates.find_release()
        self.updates.ask.assert_any_await('peer-b', {'action': 'catalog', 'refresh': True})
        self.updates.ask.assert_any_await('peer-b', {'action': 'catalog'})
        self.assertEqual(result, {'source': 'peer-b', 'release': self.latest.model_dump()})

    async def test_preserves_newer_verified_catalog_when_github_returns_an_older_release(self):
        self.updates.cached_seed_release.return_value = self.latest
        with patch.object(update_release, 'latest_release', return_value=self.previous):
            result = await self.updates.find_release()
        self.assertEqual(result, {'source': 'cache', 'release': self.latest.model_dump()})

    async def test_does_not_install_older_offer_over_a_locally_installed_release(self):
        self.updates.verify_source = AsyncMock()
        self.updates.local_status = Mock(return_value=None)
        self.updates.local_path = None
        self.updates.target = 'windows-amd64'
        self.updates.root = Path('fixture')
        self.updates.schema = 30
        self.updates.build = {'commit': self.latest.commit, 'version': '0.4.0'}
        self.updates.cached_seed_release.return_value = self.latest
        self.updates.remote.work.return_value = True
        offer = SimpleNamespace(target='local', expires=int(grove_updates.time.time()) + 60, release=self.previous)
        with patch.object(grove_updates.worker, 'read_record', return_value=None):
            result = await self.updates.accept(offer)
        self.assertEqual(result, {'status': 'unsupported', 'reason': 'older_release'})

    async def test_manual_install_waits_until_its_signed_build_is_identified(self):
        self.updates.verify_source = AsyncMock()
        self.updates.local_status = Mock(return_value=None)
        self.updates.check_baseline = Mock()
        self.updates.local_path = Path('local.json')
        self.updates.root = Path('fixture')
        self.updates.target = 'windows-amd64'
        self.updates.schema = 30
        self.updates.build = {'commit': self.latest.commit, 'version': self.latest.version}
        self.updates.remote.work.return_value = True
        offer = SimpleNamespace(target='local', expires=int(grove_updates.time.time()) + 60, release=self.previous)
        with patch.object(grove_updates.worker, 'read_record', return_value=None), \
                patch.object(grove_updates.worker, 'write_record') as saved:
            self.assertEqual(await self.updates.accept(offer), {
                'status': 'waiting_grove', 'reason': 'installed_release_unknown'})
            saved.assert_not_called()
        self.updates.check_baseline.assert_called_once()

    async def test_manual_install_recovers_its_own_signed_build_from_grove(self):
        self.updates.root = Path('fixture')
        self.updates.build = {'commit': self.previous.commit, 'version': self.previous.version}
        self.updates.github_catalog = self.latest
        self.updates.ask = AsyncMock(return_value={'release': self.previous.model_dump()})
        with patch.object(grove_updates.worker, 'write_record') as saved, \
                patch.object(update_release, 'latest_release') as github:
            await self.updates.recover_baseline()
        saved.assert_called_once_with(self.updates.root / grove_updates.worker.INSTALLED_RELEASE, self.previous.model_dump())
        github.assert_not_called()

    async def test_older_peer_can_still_supply_a_signed_catalog(self):
        response = {'pending': False, 'release': self.latest.model_dump()}
        self.updates.remote.call = AsyncMock(side_effect=[PeerError('INVALID_REQUEST', 'Unknown request'), response])
        result = await self.updates.ask('peer-a', {'action': 'catalog', 'refresh': True})
        self.assertEqual(result, response)
        self.updates.remote.call.assert_awaited_with('peer-a', grove_updates.METHOD, {'action': 'catalog'}, diagnostic=True)

    async def test_older_panel_can_confirm_current_version_during_rolling_upgrade(self):
        old = SimpleNamespace(node_id='existing-member')
        self.updates.local_path = 'local.json'
        self.updates.target = 'windows-amd64'
        self.updates.build = {'commit': self.latest.commit}
        self.updates.verify_source = AsyncMock(side_effect=PeerError('GROVE_USER_AUTHORIZATION_REQUIRED', 'sign first'))
        offer = SimpleNamespace(job='a' * 32, target='local', release=self.latest,
                                expires=int(grove_updates.time.time()) + 60, identity=['realm', 'user', 1, 0, 0])
        with patch.object(grove_updates.worker, 'read_record', return_value=None), \
                patch.object(grove_updates.worker, 'write_record') as saved:
            current = await self.updates.accept(offer, old)
            self.assertEqual(current, {'status': 'succeeded', 'reason': 'already_current'})
            self.updates.remote.work.assert_any_await(self.updates.authorize_member, old, rpc=True)
            self.updates.verify_source.assert_not_awaited()
            self.updates.build['commit'] = self.previous.commit
            with self.assertRaises(PeerError):
                await self.updates.accept(offer, old)
        saved.assert_not_called()

    async def test_outdated_recipient_is_reported_without_retrying_the_offer(self):
        self.updates.remote.call = AsyncMock(side_effect=[
            PeerError('INVALID_REQUEST', 'Legacy update protocol'),
            {'pending': False, 'release': self.latest.model_dump()},
        ])
        result = await self.updates.ask('peer-a', {'action': 'offer', 'intent': {'identity': {'grant': 'fixture'}}})
        self.assertEqual(result, {'status': 'unsupported', 'reason': 'upgrade_from_older_panel'})
        self.assertEqual([call.args[2]['action'] for call in self.updates.remote.call.await_args_list], ['offer', 'catalog'])

    async def test_split_scopes_history_and_reconciliation_without_erasing_receipts(self):
        panel = self.updates
        remaining = ['local', 'offline', 'b', 'c', 'd', 'e']
        moved = [f'moved-{index}' for index in range(7)]
        panel.group_directory.return_value = self.directory(*remaining, 'joined-later')
        panel.remote.peer_deployment = AsyncMock(side_effect=PeerError('OFFLINE', 'offline'))
        panel.ask = AsyncMock(return_value=None)
        panel.prepare_group_archives = Mock()
        panel.remote.work.return_value = remaining
        batch = {'job': 'a' * 32, 'release': self.latest.model_dump(),
                 'identity': grove_authorization.issue(self.key, {'identity': self.identity}, []),
                 'expires': int(grove_updates.time.time()) + 600,
                 'nodes': {node: {'status': 'succeeded'} for node in remaining + moved}}
        with TemporaryDirectory() as directory:
            panel.group_path = Path(directory) / 'group.json'
            grove_updates.worker.write_record(panel.group_path, batch)
            status = panel.group_status()
            self.assertEqual(set(status['nodes']), set(remaining))
            self.assertEqual(await panel.refresh_group_receipts(), status)
            batch['nodes']['offline'] = {'status': 'queued', 'reason': 'waiting_node'}
            batch['nodes'][moved[0]] = {'status': 'failed'}
            batch['nodes'][moved[1]] = {'status': 'installing'}
            grove_updates.worker.write_record(panel.group_path, batch)
            status = await panel.refresh_group_receipts()
            self.assertEqual(set(status['nodes']), set(remaining))
            panel.remote.peer_deployment.assert_awaited_once_with('offline')
            await panel.tick_group()
            self.assertEqual([call.args[0] for call in panel.ask.await_args_list], ['offline'])
            self.assertEqual(grove_updates.worker.read_record(panel.group_path), batch)
            batch['nodes']['b'] = {'status': 'downloading', 'reason': 'fetching_from_grove',
                                   'package_source_node': moved[2]}
            grove_updates.worker.write_record(panel.group_path, batch)
            self.assertNotIn('package_source_node', panel.group_status()['nodes']['b'])
            self.assertEqual(grove_updates.worker.read_record(panel.group_path), batch)

    async def test_new_grove_cannot_inherit_or_resume_the_previous_groves_job(self):
        panel = self.updates
        panel.group_path = Path('group.json')
        panel.remote.peer_deployment = AsyncMock()
        panel.ask = AsyncMock()
        batch = {'job': 'b' * 32, 'release': self.latest.model_dump(), 'identity': self.identity,
                 'expires': int(grove_updates.time.time()) + 600,
                 'nodes': {'local': {'status': 'succeeded'}, 'peer-a': {'status': 'installing'},
                           'peer-b': {'status': 'failed'}}}
        with patch.object(grove_updates.worker, 'read_record', return_value=batch), \
                patch.object(grove_updates.worker, 'write_record') as saved:
            for directory in (None, self.directory('local', 'peer-a', 'peer-b', realm='new')):
                panel.group_directory.return_value = directory
                self.assertEqual(panel.group_status(), {'job': None})
                self.assertEqual(await panel.refresh_group_receipts(), {'job': None})
                await panel.tick_group()
            panel.remote.peer_deployment.assert_not_awaited()
            panel.ask.assert_not_awaited()
            saved.assert_not_called()

    async def test_waiting_nodes_allow_retry_or_new_release_and_resume_on_reconnect(self):
        panel = self.updates
        panel.local_id = 'spm1-' + '0' * 64
        offline = 'spm1-' + '1' * 64
        online = 'spm1-' + '2' * 64
        members = [panel.local_id, offline, online]
        panel.group_directory.return_value = self.directory(*members)
        now = int(grove_updates.time.time())
        reachable = {online}
        panel.prepare_group_archives = Mock()
        panel.accept = AsyncMock(return_value={'status': 'succeeded', 'reason': 'already_current'})
        panel.ask = AsyncMock(side_effect=lambda node, _: {'status': 'succeeded'} if node in reachable else None)
        panel.state = SimpleNamespace()
        actor = SimpleNamespace(address='fixture')
        proof = grove_authorization.issue(self.key, {'identity': self.identity}, [])

        async def work(fn, *_args):
            if fn is grove_updates.source_grant:
                return proof
            if fn == panel.members:
                return members
            if fn == panel.group_directory:
                return panel.group_directory()
            return None

        panel.remote.work = work
        work_dir = Path.cwd() / 'work/tmp/test-grove-offline-updates'
        work_dir.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=work_dir) as directory:
            panel.group_path = Path(directory) / 'group.json'
            previous = {'job': 'a' * 32, 'release': self.previous.model_dump(), 'identity': proof,
                        'expires': now + 600, 'nodes': {panel.local_id: {'status': 'succeeded'},
                        offline: {'status': 'queued', 'reason': 'waiting_node'}, online: {'status': 'failed'},
                        'departed': {'status': 'installing'}}}
            for release in (self.previous, self.latest):
                with self.subTest(release=release.tag):
                    reachable.discard(offline)
                    grove_updates.worker.write_record(panel.group_path, previous)
                    panel.catalog = release
                    intent = grove_updates.StartUpdate(tag=release.tag, commit=release.commit)
                    first, duplicate = await asyncio.gather(panel.start(intent, actor), panel.start(intent, actor))
                    self.assertNotEqual(first['job'], previous['job'])
                    self.assertEqual(set(first['nodes']), set(members))
                    self.assertEqual(first['job'], duplicate['job'])
                    self.assertEqual(first['release']['commit'], release.commit)
                    other = self.previous if release == self.latest else self.latest
                    panel.catalog = other
                    with self.assertRaises(PeerError) as busy:
                        await panel.start(grove_updates.StartUpdate(tag=other.tag, commit=other.commit), actor)
                    self.assertEqual(busy.exception.code, 'CONFLICT')
                    await panel.tick_group()
                    self.assertEqual(panel.group_status()['nodes'][offline], {'status': 'queued', 'reason': 'waiting_node'})
                    self.assertEqual(panel.group_status()['nodes'][online], {'status': 'succeeded'})
                    reachable.add(offline)
                    await panel.tick_group()
                    self.assertEqual(panel.group_status()['nodes'][offline], {'status': 'succeeded'})
                    self.assertEqual(panel.ask.await_args.args[1]['intent']['release']['commit'], release.commit)

    async def test_disconnected_installation_blocks_only_during_its_reconnect_grace(self):
        panel = self.updates
        panel.group_path = Path('group.json')
        panel.prepare_group_archives = Mock()
        panel.ask = AsyncMock(return_value=None)
        now = int(grove_updates.time.time())
        batch = {'job': 'a' * 32, 'release': self.latest.model_dump(), 'identity': self.identity, 'expires': now + 600,
                 'nodes': {'local': {'status': 'succeeded'}, 'peer-a': {'status': 'installing'}}}
        with patch.object(grove_updates.worker, 'read_record', return_value=batch), \
                patch.object(grove_updates.worker, 'write_record'):
            with patch.object(grove_updates.time, 'time', return_value=now):
                await panel.tick_group()
            self.assertTrue(grove_updates.blocks_group_start(batch['nodes']['peer-a']))
            with patch.object(grove_updates.time, 'time', return_value=now + grove_updates.GROUP_DISCONNECT_GRACE):
                await panel.tick_group()
            self.assertFalse(grove_updates.blocks_group_start(batch['nodes']['peer-a']))
            panel.ask.return_value = {'status': 'installing'}
            await panel.tick_group()
            self.assertEqual(batch['nodes']['peer-a'], {'status': 'installing'})
            self.assertTrue(grove_updates.blocks_group_start(batch['nodes']['peer-a']))

    async def test_mixed_version_retains_the_proof_an_old_recipient_accepted(self):
        self.updates.group_path = 'group.json'
        self.updates.prepare_group_archives = Mock()
        now = int(grove_updates.time.time())
        login = grove_authorization.issue(self.key, {'identity': self.identity}, [])
        rolling = grove_authorization.issue(self.key, {'expires_at': now + 5}, [])
        batch = {'job': 'b' * 32, 'release': self.latest.model_dump(), 'identity': login,
                 'rolling_update': rolling, 'rolling_nodes': [], 'expires': now + 60,
                 'nodes': {'local': {'status': 'succeeded'}, 'peer-a': {'status': 'queued'}, 'peer-b': {'status': 'queued'}}}

        async def ask(node, params):
            identity = params['intent']['identity']
            if node == 'peer-a' and identity == login:
                return {'status': 'failed', 'reason': 'user_authorization_required'}
            self.assertEqual(identity, rolling if node == 'peer-a' else login)
            return {'status': 'installing'}

        self.updates.ask = AsyncMock(side_effect=ask)
        with patch.object(grove_updates.worker, 'read_record', return_value=batch), \
                patch.object(grove_updates.worker, 'write_record'):
            await self.updates.tick_group()
            self.assertEqual(batch['rolling_nodes'], ['peer-a'])
            self.assertEqual(batch['nodes']['peer-a']['status'], 'installing')
            with patch.object(grove_updates.time, 'time', return_value=now + 10):
                await self.updates.tick_group()
        self.assertEqual(self.updates.ask.await_count, 5)

    async def test_completed_group_reconciles_manually_installed_target_versions(self):
        self.updates.group_path = 'group.json'
        self.updates.build = {'commit': self.latest.commit}
        self.updates.release_for_commit = Mock(return_value=self.previous)
        self.updates.ask = AsyncMock()
        self.updates.prepare_group_archives = Mock()
        failed = {'status': 'failed', 'reason': 'user_authorization_required'}
        removed = {'status': 'unsupported', 'reason': 'member_removed'}
        current = {'status': 'succeeded', 'reason': 'already_current'}
        batch = {'job': 'b' * 32, 'release': self.latest.model_dump(), 'expires': int(grove_updates.time.time()) - 1,
                 'identity': self.identity,
                 'nodes': {'local': failed, 'peer-a': failed, 'peer-b': failed, 'peer-c': failed, 'peer-d': removed}}
        self.updates.remote.peer_deployment = AsyncMock(side_effect=[
            {'build': {'commit': self.latest.commit}},
            {'build': {'version': self.latest.version, 'commit': self.previous.commit}},
            PeerError('OFFLINE', 'The panel is offline'),
        ])
        with patch.object(grove_updates.worker, 'read_record', return_value=batch), \
                patch.object(grove_updates.worker, 'write_record') as saved:
            await self.updates.tick_group()
            self.assertEqual(batch['nodes'], {'local': current, 'peer-a': current, 'peer-b': failed,
                                             'peer-c': failed, 'peer-d': removed})
            self.assertEqual(saved.call_count, 1)
            await self.updates.tick_group()
            self.assertEqual(self.updates.remote.peer_deployment.await_count, 3)
            self.assertEqual(saved.call_count, 1)
            self.updates.remote.peer_deployment.side_effect = None
            self.updates.remote.peer_deployment.return_value = {'build': {'commit': self.latest.commit}}
            self.updates.group_version_check_at = 0
            await self.updates.tick_group()
            self.assertEqual(batch['nodes']['peer-b'], current)
            self.assertEqual(batch['nodes']['peer-c'], current)
            self.assertEqual(batch['nodes']['peer-d'], removed)
            self.assertEqual(saved.call_count, 2)
        self.updates.ask.assert_not_awaited()
        self.updates.prepare_group_archives.assert_not_called()

    async def test_manual_check_reconciles_running_releases_without_waiting_for_the_background_check(self):
        panel = self.updates
        panel.build = {'commit': self.latest.commit}
        panel.group_version_check_at = grove_updates.time.monotonic() + 60
        panel.release_for_commit = Mock(side_effect=lambda commit: self.latest if commit == self.latest.commit else None)
        failed = {'status': 'failed', 'reason': 'installer_failed'}
        waiting = {'status': 'queued', 'reason': 'waiting_node'}
        current = {'status': 'succeeded', 'reason': 'already_current'}
        newer = {'status': 'succeeded', 'reason': 'older_release'}
        batch = {'job': 'b' * 32, 'release': self.previous.model_dump(), 'expires': int(grove_updates.time.time()) + 60,
                 'identity': self.identity,
                 'nodes': {'local': failed, 'newer': failed, 'same': waiting, 'offline': waiting}}
        panel.group_directory.return_value = self.directory(*batch['nodes'])
        panel.remote.peer_deployment = AsyncMock(side_effect=[
            {'build': {'commit': self.latest.commit}},
            PeerError('OFFLINE', 'The panel is offline'),
            {'build': {'commit': self.previous.commit}},
        ])
        work_dir = Path.cwd() / 'work/tmp/test-grove-update-receipts'
        work_dir.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=work_dir) as directory:
            panel.group_path = Path(directory) / 'group.json'
            grove_updates.worker.write_record(panel.group_path, batch)
            result = await panel.refresh_group_receipts()
            self.assertEqual(result['job'], batch['job'])
            self.assertEqual(result['nodes'], {'local': newer, 'newer': newer, 'same': current, 'offline': waiting})
            self.assertEqual(panel.group_status(), result)

    async def test_background_version_check_needs_a_valid_release_for_the_observed_commit(self):
        panel = self.updates
        panel.release_for_commit = Mock(return_value=None)
        failed = {'status': 'failed', 'reason': 'installer_failed'}
        newer = self.release(3)
        batch = {'release': self.latest.model_dump(), 'nodes': dict.fromkeys(['newer', 'older', 'unsigned', 'wrong'], failed)}
        versions = {'newer': newer.commit, 'older': self.previous.commit,
                    'unsigned': newer.commit, 'wrong': self.release(4).commit}
        panel.remote.peer_deployment = AsyncMock(side_effect=lambda node: {'build': {'commit': versions[node]}})
        proofs = {'newer': newer.model_dump(), 'older': self.previous.model_dump(),
                  'unsigned': {**newer.model_dump(), 'signature': self.previous.signature},
                  'wrong': newer.model_dump()}
        panel.ask = AsyncMock(side_effect=lambda node, _: {'release': proofs[node]})
        await panel.reconcile_group_versions(batch)
        for node, commit in versions.items():
            panel.ask.assert_any_await(node, {'action': 'release_for_commit', 'commit': commit})
        self.assertEqual(batch['nodes'], {'newer': {'status': 'succeeded', 'reason': 'older_release'},
                                         'older': failed, 'unsigned': failed, 'wrong': failed})

    async def test_late_version_reconciliation_leaves_a_new_group_job_intact(self):
        self.updates.group_path = 'group.json'
        batch = {'job': 'b' * 32, 'release': self.latest.model_dump(), 'expires': int(grove_updates.time.time()) + 60,
                 'identity': self.identity,
                 'nodes': {'peer-a': {'status': 'failed', 'reason': 'user_authorization_required'}}}
        replacement = {**batch, 'job': 'c' * 32, 'nodes': {'peer-a': {'status': 'queued'}}}
        self.updates.remote.peer_deployment = AsyncMock(return_value={'build': {'commit': self.latest.commit}})
        with patch.object(grove_updates.worker, 'read_record', side_effect=[batch, replacement]), \
                patch.object(grove_updates.worker, 'write_record') as saved:
            await self.updates.tick_group()
        self.updates.remote.peer_deployment.assert_awaited_once_with('peer-a')
        saved.assert_not_called()
        self.assertEqual(replacement['nodes']['peer-a'], {'status': 'queued'})

    async def test_reports_the_selected_supplier_and_clears_it_before_trying_another(self):
        asset = self.latest.packages['windows-amd64']
        self.updates.ask = AsyncMock(return_value={'ready': True})
        self.updates.transfer = AsyncMock(side_effect=[False, True])
        report = Mock()

        self.assertTrue(await self.updates.from_members(asset, wait_for_sources=False, on_transfer=report))
        suppliers = [entry.args[0] for entry in self.updates.transfer.await_args_list]
        self.assertEqual({*suppliers}, {'peer-a', 'peer-b'})
        self.assertEqual([entry.args[0] for entry in report.call_args_list], [suppliers[0], None, suppliers[1]])

    async def test_group_receipt_uses_the_actual_supplier_when_reported(self):
        origin = 'spm1-' + '0' * 64
        supplier = 'spm1-' + '1' * 64
        receiving = 'spm1-' + '2' * 64
        legacy = 'spm1-' + '3' * 64
        finished = 'spm1-' + '4' * 64
        self.updates.local_id = origin
        self.updates.group_path = 'group.json'
        self.updates.remote.work.return_value = [origin, supplier, receiving, legacy, finished]
        self.updates.group_directory.return_value = self.directory(origin, supplier, receiving, legacy, finished)
        self.updates.prepare_group_archives = Mock()
        batch = {'job': 'a' * 32, 'release': self.latest.model_dump(), 'identity': self.identity,
                 'expires': int(grove_updates.time.time()) + 60,
                 'nodes': {origin: {'status': 'succeeded'}, supplier: {'status': 'succeeded'},
                           receiving: {'status': 'queued'}, legacy: {'status': 'queued'}, finished: {'status': 'queued'}}}
        self.updates.ask = AsyncMock(side_effect=lambda node, _: {
            receiving: {'status': 'downloading', 'reason': 'fetching_from_grove',
                        'source_node': origin, 'package_source_node': supplier},
            legacy: {'status': 'downloading', 'reason': 'fetching_from_grove', 'source_node': origin},
            finished: {'status': 'installing', 'package_source_node': supplier},
        }[node])

        with patch.object(grove_updates.worker, 'read_record', return_value=batch), \
                patch.object(grove_updates.worker, 'write_record') as saved:
            await self.updates.tick_group()
            receipt = self.updates.group_status()['nodes']
        saved.assert_called_once()
        self.assertEqual(receipt[receiving]['package_source_node'], supplier)
        self.assertNotIn('package_source_node', receipt[legacy])
        self.assertNotIn('package_source_node', receipt[finished])

    async def test_local_receipt_clears_the_supplier_when_installation_starts(self):
        origin = 'spm1-' + '0' * 64
        supplier = 'spm1-' + '1' * 64
        self.updates.local_id = 'spm1-' + '2' * 64
        self.updates.local_path = 'local.json'
        self.updates.root = Path('fixture')
        self.updates.build = {'commit': self.previous.commit}
        self.updates.cached_seed_release.return_value = self.previous
        self.updates.target = 'windows-amd64'
        self.updates.state = SimpleNamespace(directory='fixture')
        self.updates.verify_source = AsyncMock()
        offer = grove_updates.Offer(job='a' * 32, expires=int(grove_updates.time.time()) + 60,
                                   release=self.latest, target=self.updates.local_id, identity={'fixture': 'verified elsewhere'})
        job = {'job': offer.job, 'release': self.latest.model_dump(), 'source': offer.identity,
               'source_node': origin, 'accepted_at': int(grove_updates.time.time()), 'expires': offer.expires, 'status': 'queued'}

        async def acquire(asset, *, on_transfer):
            on_transfer(supplier)
            receipt = self.updates.local_status(offer, origin)
            self.assertEqual(receipt['package_source_node'], supplier)
            self.assertEqual(receipt['source_node'], origin)
            return True

        self.updates.acquire = acquire
        with patch.object(grove_updates.worker, 'read_record', return_value=job), \
                patch.object(grove_updates.worker, 'write_record'), patch.object(grove_updates.worker, 'launch'):
            await self.updates.run_node(job)
            self.assertEqual(self.updates.local_status(offer, origin), {'status': 'installing', 'source_node': origin})


class GitHubReleaseListTest(unittest.TestCase):
    def test_release_list_revalidates_through_the_http_cache(self):
        with patch.object(update_release, 'build_opener') as opener, \
                patch.object(update_release.time, 'time_ns', side_effect=[101, 102]):
            opener.return_value.open.return_value.__enter__.return_value.read.return_value = b'[]'
            self.assertIsNone(update_release.latest_release())
            self.assertIsNone(update_release.latest_release())
        requests = [call.args[0] for call in opener.return_value.open.call_args_list]
        self.assertEqual([request.full_url for request in requests],
                         [f'{update_release.API}/releases?per_page=10&_={timestamp}' for timestamp in (101, 102)])
        self.assertTrue(all(request.get_header('Cache-control') == 'no-cache' for request in requests))

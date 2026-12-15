"""Functional account lifecycle against an isolated, retired-issuer Grove."""
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pyotp import TOTP

from spearmint import auth, grove, grove_accounts, grove_authorization, grove_continuity, grove_device_login, grove_login
from spearmint.grove_account_service import GroveAccountService
from spearmint import grove_membership
from spearmint.maintenance import backup, restore, verify_backup
from spearmint.state import State
from spearmint.peer.grove_service_admin import source_identity
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError, wire_b64
from spearmint.peer.services import PeerServices
from test_grove_voters import VoterFixture


def public_key(key):
    return wire_b64(key.public_key().public_bytes_raw())


def device_login(state, username, key):
    challenge = grove_device_login.challenge(state, username, 'fixture')
    return grove_device_login.finish(state, grove_authorization.issue(key, challenge, []), 'fixture')


class AccountLink:
    renew_grove_snapshot = PeerServices.renew_grove_snapshot
    grove_continuity_vote = PeerServices.grove_continuity_vote

    def __init__(self, state, network):
        self.state = state
        self.local_id = state.identity()[0]
        self.network = network
        self.grove_accounts = GroveAccountService(state, self)

    async def work(self, method, *args, **kwargs):
        return method(*args)

    async def call(self, node, method, params, **kwargs):
        target = self.network.get(node)
        if not target:
            raise PeerError('OFFLINE', 'Owned fixture link is disconnected')
        with target.state.connect(read_only=True) as db:
            pair = configured(db, self.local_id)
        if method == grove_accounts.METHOD:
            return target.grove_accounts.dispatch(pair, params)
        if method == grove_continuity.ACCOUNTS_VOTE_METHOD:
            return target.grove_continuity_vote(pair, params, method)
        raise AssertionError('Unexpected account method ' + method)

    async def request_grove_sync(self):
        pass

    async def sync(self):
        with self.state.connect(read_only=True) as db:
            current = grove_continuity.read_anchor(db)
        return await self.renew_grove_snapshot(current, standby=False)


class GroveAccountTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path.cwd() / 'work/tmp/grove-accounts/tests'
        root.mkdir(parents=True, exist_ok=True)
        temp = TemporaryDirectory(dir=root)
        self.addCleanup(temp.cleanup)
        self.fixture = VoterFixture(Path(temp.name))
        self.network = {}
        self.links = [AccountLink(state, self.network) for state in self.fixture.all_states]
        self.network.update((link.local_id, link) for link in self.links)
        self.one, self.two, self.three, self.member = self.links
        self.admin = self.fixture.login()

    async def test_invite_register_and_sync_with_one_voter_offline(self):
        self.network.pop(self.three.local_id)
        invite = await self.one.grove_accounts.run('invite', 'invitee', 'fixture', role='remote_operator', actor=self.admin)
        users = grove.describe(self.two.state, private=True)['users']
        pending = next(user for user in users if user['name'] == 'invitee')
        self.assertTrue(pending['pending'])
        self.assertIsNone(pending['person_id'])
        key = Ed25519PrivateKey.generate()
        registered = await self.two.grove_accounts.run('register', 'invitee', 'fixture', code=invite['code'],
                                                        device_key=public_key(key))
        self.assertIn('recovery_code', registered)
        with self.one.state.connect(read_only=True) as db:
            certified = grove_accounts.certificate(self.one.state, db, 'invitee')['proposal']['account']['profile']
        self.assertEqual(certified['id'], pending['id'])
        self.assertRegex(certified['person_id'], grove_membership.PERSON_ID)
        with self.assertRaises(PeerError) as error:
            await self.two.grove_accounts.run('register', 'invitee', 'fixture', code=invite['code'],
                                              device_key=public_key(key))
        self.assertEqual(error.exception.code, 'DENIED')

        # A non-voter and a returning voter fetch the latest certified account
        # through the normal lease renewal rather than receiving the original invite.
        self.network[self.three.local_id] = self.three
        self.assertTrue(await self.three.sync())
        self.assertTrue(await self.member.sync())
        for link in self.links:
            users = grove.describe(link.state, private=True)['users']
            self.assertEqual(next(user for user in users if user['name'] == 'invitee')['person_id'], certified['person_id'])
        self.assertIsNotNone(device_login(self.member.state, 'invitee', key))
        with self.one.state.connect(read_only=True) as db:
            snapshot = grove_continuity.snapshot(self.one.state, db, self.fixture.realm['id'], self.member.local_id)
        self.assertTrue(snapshot['profiles_only'])
        self.assertEqual(snapshot['records'], [])
        with self.one.state.connect(write=True) as db:
            db.execute('DELETE FROM grove_login_verifier')
            grove_accounts.restore_verifiers(self.one.state, db)
        self.assertIsNotNone(device_login(self.one.state, 'invitee', key))
        self.network.clear()
        self.fixture.expire_freshness()
        with self.member.state.connect(write=True) as db:
            db.execute('UPDATE grove_login_continuity SET lease_until=lease_until-900')
            self.assertEqual(db.execute('SELECT count(*) FROM grove_login_verifier').fetchone()[0], 0)
        offline_session = device_login(self.member.state, 'invitee', key)
        actor = auth.actor_for(self.member.state, offline_session[0], 'fixture')
        self.assertEqual(actor.role, 'remote_operator')
        self.assertEqual(grove_membership.session_context(self.member.state, actor)['person_id'], certified['person_id'])

    async def test_mixed_voter_rollout_retries_a_single_compatible_format(self):
        # One new voter, one older voter and one offline. Older voters ignore
        # unknown proof metadata, but must still sign the exact same proposal.
        self.network.pop(self.three.local_id)
        original = self.two.grove_accounts.dispatch
        rounds = []

        def old_voter(pair, params):
            if params['action'] == 'prepare':
                rounds.append(params['term'])
                params = {**params, 'proof': {k: v for k, v in params['proof'].items() if k != 'mint_person'}}
            return original(pair, params)

        self.two.grove_accounts.dispatch = old_voter
        key = Ed25519PrivateKey.generate()
        receipt = await self.one.grove_accounts.run('create', 'mixed', 'fixture', role='remote_operator',
                                                   device_key=public_key(key), actor=self.admin)
        self.assertEqual(receipt['confirmed'], 2)
        self.assertEqual(len(rounds), 2)
        self.assertLess(rounds[0], rounds[1])
        with self.two.state.connect(read_only=True) as db:
            self.assertNotIn('person_id', grove_accounts.record_for(db, 'mixed')['profile'])
        users = grove.describe(self.one.state, private=True)['users']
        person = next(user for user in users if user['name'] == 'mixed')['person_id']
        token, _ = device_login(self.two.state, 'mixed', key)
        actor = auth.actor_for(self.two.state, token, 'fixture')
        self.assertEqual(grove_membership.session_context(self.two.state, actor)['person_id'], person)

    async def test_admin_creation_assisted_and_self_service_reset(self):
        before = grove_membership.session_context(self.one.state, self.admin)
        second_key = Ed25519PrivateKey.generate()
        await self.one.grove_accounts.run('create', 'second-admin', 'fixture', role='node_admin',
                                          device_key=public_key(second_key), actor=self.admin)
        session = device_login(self.two.state, 'second-admin', second_key)
        self.assertIsNotNone(session)
        second_admin = auth.actor_for(self.two.state, session[0], 'fixture')
        self.assertIsNotNone(source_identity(self.two.state, self.two.local_id, None, second_admin))
        self.fixture.authorize(self.two.state, second_admin, 'second-admin', scopes=['accounts'], signer=second_key)
        assistance = await self.two.grove_accounts.run('assist', 'admin', 'fixture', actor=second_admin)
        reset = await self.two.grove_accounts.run('reset', 'admin', 'fixture', code=assistance['code'],
                                                   device_key=public_key(Ed25519PrivateKey.generate()))
        with self.one.state.connect(read_only=True) as db:
            self.assertIsNone(auth.active_session(db, self.admin.token_hash, int(time.time())))
        self.assertIsNone(grove_login.login(self.three.state, 'admin', self.fixture.password, TOTP(self.fixture.secret).now(), 'fixture'))
        key = Ed25519PrivateKey.generate()
        own_reset = await self.three.grove_accounts.run('reset', 'admin', 'fixture', code=reset['recovery_code'],
                                                         device_key=public_key(key))
        self.assertNotEqual(reset['recovery_code'], own_reset['recovery_code'])
        token, _ = device_login(self.three.state, 'admin', key)
        after = auth.actor_for(self.three.state, token, 'fixture')
        self.assertEqual(grove_membership.session_context(self.three.state, after), before)
        for code in (assistance['code'], reset['recovery_code']):
            with self.assertRaises(PeerError) as error:
                await self.one.grove_accounts.run('reset', 'admin', 'fixture', code=code, device_key=public_key(key))
            self.assertEqual(error.exception.code, 'DENIED')

    async def test_restore_preserves_both_legacy_and_new_identity_bindings(self):
        state = self.one.state
        result = await self.one.grove_accounts.run('create', 'new-person', 'fixture', role='remote_operator',
            device_key=public_key(Ed25519PrivateKey.generate()), actor=self.admin)
        before = grove.describe(state, private=True)['users']
        binding = next(u['person_id'] for u in before if u['name'] == 'new-person')
        await self.two.grove_accounts.run('reset', 'new-person', 'fixture', code=result['recovery_code'],
                                         device_key=public_key(Ed25519PrivateKey.generate()))
        folder = state.directory.parent / 'verified-snapshot'
        self.assertEqual(backup(state, folder), self.one.local_id)
        self.assertEqual(verify_backup(folder)['node_id'], self.one.local_id)
        destination = State(state.directory.parent / 'restored')
        destination.prepare_directory()
        restore(destination, folder, None)
        self.assertEqual(destination.verify_schema()[1], state.verify_schema()[1])
        with destination.connect(read_only=True) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM session').fetchone()[0], 0)
            self.assertEqual(grove_accounts.record_for(db, 'new-person')['profile']['person_id'], binding)
        users = grove.describe(destination, private=True)['users']
        self.assertEqual({u['id']: u['person_id'] for u in users}, {u['id']: u['person_id'] for u in before})

    async def test_recovery_code_can_be_generated_for_existing_grove_account(self):
        code = await self.one.grove_accounts.run('recovery-code', 'admin', 'fixture',
                                                  actor=self.admin, current_password=self.fixture.password)
        self.assertIn('recovery_code', code)
        key = Ed25519PrivateKey.generate()
        await self.two.grove_accounts.run('reset', 'admin', 'fixture', code=code['recovery_code'], device_key=public_key(key))
        self.assertIsNotNone(device_login(self.three.state, 'admin', key))

    async def test_existing_admin_can_bind_and_restore_access_without_the_issuer(self):
        key = Ed25519PrivateKey.generate()
        self.fixture.authorize(self.one.state, self.admin, 'admin', scopes=['self'], signer=key)
        self.network.pop(self.three.local_id)
        with self.assertRaisesRegex(PeerError, '请先生成并保存账号恢复码'):
            await self.one.grove_accounts.run('bind-device', 'admin', 'fixture', actor=self.admin)
        recovery = await self.one.grove_accounts.run('recovery-code', 'admin', 'fixture',
                                                     actor=self.admin, current_password=self.fixture.password)
        self.assertIn('recovery_code', recovery)
        await self.one.grove_accounts.run('bind-device', 'admin', 'fixture', actor=self.admin)
        with self.one.state.connect(read_only=True) as db:
            self.assertIsNone(auth.active_session(db, self.admin.token_hash, int(time.time())))
            self.assertIsNone(db.execute('SELECT 1 FROM grove_login_verifier WHERE user_id=?',
                                         (self.fixture.users[0]['id'],)).fetchone())
        self.assertIsNone(grove_login.login(self.two.state, 'admin', self.fixture.password,
                                            TOTP(self.fixture.secret).now(), 'fixture'))

        self.network[self.three.local_id] = self.three
        self.assertTrue(await self.three.sync())
        self.assertTrue(await self.member.sync())
        self.assertIsNotNone(device_login(self.three.state, 'admin', key))

        replacement = Ed25519PrivateKey.generate()
        recovered = await self.member.grove_accounts.run('reset', 'admin', 'fixture',
                                                         code=recovery['recovery_code'], device_key=public_key(replacement))
        self.assertNotEqual(recovery['recovery_code'], recovered['recovery_code'])
        self.assertIsNotNone(device_login(self.one.state, 'admin', replacement))

    async def test_quorum_loss_leaves_account_unchanged(self):
        self.network.pop(self.two.local_id)
        self.network.pop(self.three.local_id)
        with self.assertRaises(PeerError) as error:
            await self.one.grove_accounts.run('invite', 'waiting', 'fixture', role='remote_operator', actor=self.admin)
        self.assertEqual(error.exception.code, 'GROVE_QUORUM_REQUIRED')
        with self.one.state.connect(read_only=True) as db:
            self.assertEqual(grove_accounts.versions(db), {})

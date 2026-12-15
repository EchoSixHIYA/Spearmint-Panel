import asyncio
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pyotp import parse_uri

from spearmint import auth, grove, grove_accounts, grove_membership
from spearmint.app import create_app
from spearmint.config import Config
from spearmint.peer.services import PeerServices
from spearmint.state import State
from test_grove_accounts import AccountLink, device_login, public_key
from test_grove_voters import VoterFixture


class PersonalAccounts(unittest.TestCase):
    def setUp(self):
        work = Path.cwd() / 'work/tmp/grove-personal-tests'
        work.mkdir(parents=True, exist_ok=True)
        folder = TemporaryDirectory(dir=work)
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.url = 'https://localhost:18443'
        self.headers = {'Origin': self.url}

    def client(self, state):
        app = create_app(Config(state.directory, self.url, self.root / 'web', self.root / 'docker'))
        client = TestClient(app, base_url=self.url)
        self.addCleanup(client.close)
        return client

    def test_first_node_invites_without_a_continuity_anchor(self):
        state = State(self.root / 'first')
        state.initialize(lambda: auth.PASSWORD.hash('owned-fixture-admin'))
        client = self.client(state)
        login = client.post('/api/v1/session', json={'username': 'admin', 'password': 'owned-fixture-admin'}, headers=self.headers)
        self.assertEqual(login.status_code, 200, login.text)
        actor = auth.actor_for(state, client.cookies[auth.COOKIE], 'fixture')
        grove.create(state, Config(state.directory, self.url, self.root, self.root), 'First', actor)
        info = client.get('/api/v1/auth/grove/info').json()
        self.assertTrue(info['local_issuer'] and info['account_management'])
        admin = {**self.headers, 'X-CSRF-Token': login.json()['csrf_token']}
        body = {'username': 'newbie', 'role': 'remote_operator'}
        invite = client.post('/api/v1/grove/accounts/invite', json=body, headers=admin)
        self.assertEqual(invite.status_code, 200, invite.text)
        self.assertTrue(next(u for u in client.get('/api/v1/grove').json()['users'] if u['name']=='newbie')['pending'])
        second = client.post('/api/v1/grove/accounts/invite', json=body, headers=admin).json()
        other = self.client(state)
        credentials = {'username': 'newbie', 'password': 'new-account-password'}
        for code, success in ((invite.json()['code'], False), (second['code'], True), (second['code'], False)):
            result = other.post('/api/v1/auth/grove/account/register', json={**credentials, 'code': code}, headers=self.headers)
            self.assertEqual(result.status_code == 200, success, result.text)
        result = other.post('/api/v1/session', json=credentials, headers=self.headers)
        self.assertEqual(result.json()['method'], 'totp_rebind', result.text)
        self.assertNotIn(auth.COOKIE, other.cookies)
        enrollment = {'flow_id': result.json()['flow_id']}
        options = other.post('/api/v1/auth/totp/register/options', json=enrollment, headers=self.headers)
        factor = parse_uri(options.json()['provisioning_uri'])
        enrolled = other.post('/api/v1/auth/totp/register/finish', headers=self.headers,
                              json={**enrollment, 'code': factor.now()})
        self.assertTrue(enrolled.json()['recovery_codes'])
        with patch('spearmint.auth.time.time', return_value=time.time() + 30):
            login = other.post('/api/v1/session', json=credentials, headers=self.headers)
            self.assertEqual(login.status_code, 202, login.text)
            self.assertEqual(login.json()['method'], 'totp')
            session = other.post('/api/v1/auth/totp/finish', headers=self.headers,
                                 json={'flow_id': login.json()['flow_id'], 'code': factor.at(time.time())})
            self.assertEqual(session.status_code, 200, session.text)
            self.assertEqual(session.json()['role'], 'remote_operator')
        created = client.post('/api/v1/grove/accounts/create', json={**body, 'username':'another',
                              'password':'created-password'}, headers=admin)
        self.assertEqual(created.status_code, 200, created.text)
        self.assertEqual(other.post('/api/v1/session', json={'username':'another','password':'created-password'},
                                    headers=self.headers).json()['method'], 'totp_rebind')

    def test_personal_invite_and_initial_password(self):
        fixture = VoterFixture(self.root)
        network = {}
        links = [AccountLink(s, network) for s in fixture.all_states]
        network.update((link.local_id, link) for link in links)
        one, two, three, member = links
        admin = fixture.login()
        credential = Ed25519PrivateKey.generate()
        person = Ed25519PrivateKey.generate()
        personal_id = 'pid1-' + sha256(b'spearmint.personal.v1\0' + person.public_key().public_bytes_raw()).hexdigest()[:48]
        async def work(remote, func, *args, **kwargs):
            return func(*args)
        async def call(remote, node, method, payload, **kwargs):
            return await network[remote.local_id].call(node, method, payload)
        async def refresh(remote):
            pass
        client = self.client(two.state)
        with patch.object(PeerServices, 'work', work), patch.object(PeerServices, 'call', call), \
             patch.object(PeerServices, 'request_grove_sync', refresh):
            for name in ('invited', 'precreated'):
                password = 'temporary-password' if name == 'precreated' else None
                invitation = asyncio.run(one.grove_accounts.run('invite', name, 'fixture', actor=admin,
                                         role='remote_operator', initial_password=password))
                code = grove_accounts.activation_code(one.state, name, password) if password else invitation['code']
                signed = grove.signed('personal-membership', {'realm_id':fixture.realm['id'], 'username':name,
                    'device_key':public_key(credential), 'ticket':grove_accounts.hash_code(code)}, person)
                payload = {'username':name, 'code':code, 'device_key':public_key(credential),
                           'person':{**signed, 'public_key':public_key(person)}}
                result = client.post('/api/v1/auth/grove/account/register', json=payload, headers=self.headers)
                self.assertEqual(result.status_code, 200, result.text)
                self.assertIn('recovery_code', result.json())
                self.assertEqual(result.json()['member_id'], grove.user_id(fixture.realm['id'], 'account:' + name))
                self.assertTrue(asyncio.run(member.sync()))
                token, _ = device_login(member.state, name, credential)
                actor = auth.actor_for(member.state, token, 'fixture')
                context = grove_membership.session_context(member.state, actor)
                self.assertEqual(context['person_id'], personal_id)
                self.assertEqual(context['role'], 'remote_operator')
                with three.state.connect(read_only=True) as db:
                    entry = grove_accounts.data_for(three.state, db, name)
                    self.assertIsNone(entry['password_hash'])
                    self.assertIsNone(entry['totp'])

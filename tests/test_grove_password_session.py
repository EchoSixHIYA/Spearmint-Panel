"""Exercise management through the ordinary Grove password login endpoint."""
import asyncio
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pyotp import TOTP

from spearmint import auth, grove_authorization, grove_password_session, grove_updates, update_release
from spearmint.app import create_app
from spearmint.config import Config
from spearmint.peer.grove_service_admin import GroveServiceAdmin, source_grant
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError, wire_b64
from spearmint.peer.services import PeerServices
from test_grove_voters import VoterFixture


async def work_in_fixture(_remote, fn, *args, rpc=False):
    return fn(*args)


@patch.object(PeerServices, 'work', work_in_fixture)
class GrovePasswordSessionTest(unittest.TestCase):
    def test_http_login_starts_group_update_and_reuses_management_session(self):
        self.check_management_session(new_member=False)

    def test_profile_only_panel_manages_voters_without_storing_credentials(self):
        self.check_management_session(new_member=True)

    def test_profile_only_login_fails_closed_and_respects_permissions(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = VoterFixture(root)
            panel = fixture.new
            voters = {state.identity()[0]: state for state in fixture.states}
            allowed = set()
            sent = []
            origin = 'https://localhost:18443'

            async def call(_remote, target, method, data, **kw):
                self.assertEqual(method, grove_password_session.METHOD)
                if 'password' in data:
                    sent.append(target)
                if target not in allowed:
                    raise PeerError('OFFLINE', 'Unreachable voter')
                voter = voters[target]
                with voter.connect(read_only=True) as db:
                    pair = configured(db, panel.identity()[0])
                return grove_password_session.receive(voter, pair, data)

            with patch.object(PeerServices, 'call', call):
                app = create_app(Config(panel.directory, origin, root / 'web', root / 'docker'))
                client = TestClient(app, base_url=origin)
                self.addCleanup(client.close)

                def login(username, code):
                    return client.post('/api/v1/auth/grove/member-login', headers={'Origin': origin},
                                       json={'username': username, 'password': fixture.password, 'code': code})

                allowed.add(fixture.voters[0])
                response = login('admin', TOTP(fixture.secret).now())
                self.assertEqual(response.status_code, 503, response.text)
                self.assertEqual(response.json()['code'], 'GROVE_LOGIN_UNAVAILABLE')
                self.assertEqual(sent, [])
                self.assertIsNone(client.cookies.get(auth.COOKIE))
                with panel.connect(read_only=True) as db:
                    self.assertEqual(db.execute('SELECT count(*) FROM session').fetchone()[0], 0)
                allowed.add(fixture.voters[1])
                self.assertEqual(login('admin', None).status_code, 401)
                self.assertIsNone(client.cookies.get(auth.COOKIE))
                code = TOTP(fixture.secret).now()
                self.assertEqual(login('admin', code).status_code, 200)
                self.assertEqual(login('admin', code).status_code, 401)
                response = login('operator', TOTP(fixture.secret).now())
                self.assertEqual(response.status_code, 200, response.text)
                self.assertEqual(response.json()['membership']['role'], 'remote_operator')
                actor = auth.actor_for(panel, client.cookies.get(auth.COOKIE), 'testclient')
                proof = grove_authorization.service_session(panel, actor)
                with panel.connect(read_only=True) as db:
                    with self.assertRaises(PeerError):
                        grove_authorization.verify(db, proof, panel.identity()[0], 'updates', owner=actor)

    def test_login_after_split_contacts_only_new_grove(self):
        from test_grove_transition import split_fixture, transition, grove_governance

        with TemporaryDirectory() as tmp:
            fixture = split_fixture(Path(tmp))
            voter, panel = fixture.states[0], fixture.new
            request = transition.Split(configuration=grove_governance.inventory(voter)['configuration'],
                name='New Grove', moving=[fixture.all_states[i].identity()[0] for i in (0, 3, 5)],
                selected=fixture.voters, compact=True, confirm=True)
            result = asyncio.run(transition.coordinate(fixture.service(), request, fixture.identity))
            for state in fixture.all_states:
                transition.tick(state, now=result['at'] + 1)

            async def call(_remote, target, method, data, **kw):
                self.assertEqual(target, voter.identity()[0])
                with voter.connect(read_only=True) as db:
                    pair = configured(db, panel.identity()[0])
                return grove_password_session.receive(voter, pair, data)

            with patch.object(PeerServices, 'call', call):
                app = create_app(Config(panel.directory, 'https://localhost:18443', Path(tmp) / 'web', Path(tmp) / 'docker'))
                client = TestClient(app, base_url='https://localhost:18443')
                self.addCleanup(client.close)
                response = client.post('/api/v1/auth/grove/member-login', headers={'Origin': 'https://localhost:18443'},
                    json={'username': 'admin', 'password': fixture.password, 'code': TOTP(fixture.secret).now()})
                self.assertEqual(response.status_code, 200, response.text)
                self.assertTrue(response.json()['grove_management_ready'])
                self.assertNotEqual(response.json()['membership']['realm_id'], fixture.realm['id'])

    def check_management_session(self, *, new_member):
        work = Path.cwd() / 'work/tmp/grove-password-session'
        work.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=work) as tmp:
            root = Path(tmp)
            fixture = VoterFixture(root)
            panel, receiver = fixture.states[:2]
            if new_member:
                panel = fixture.new
            node_id = panel.identity()[0]
            nodes = {state.identity()[0]: state for state in fixture.states}
            origin = 'https://localhost:18443'
            publisher = Ed25519PrivateKey.generate()
            release = {'sequence': 43, 'tag': 'v0.4.0-preview.43', 'version': '0.4.0', 'commit': 'a' * 40,
                       'schema': 30, 'packages': {name: {'sha256': 'b' * 64, 'size': 123}
                                                  for name in update_release.TARGETS}}
            release['signature'] = wire_b64(publisher.sign(update_release.signed_bytes(release)))
            release['packages'] = {name: {**asset, 'id': 1} for name, asset in release['packages'].items()}
            initialize = grove_updates.UpdateCoordinator.__init__

            def coordinator(instance, *args, **kwargs):
                initialize(instance, *args, **kwargs)
                instance.catalog = update_release.Release.model_validate(release)
                instance.prepare_group_archives = lambda *_: None

            async def call_in_fixture(_remote, target_id, method, params, **kwargs):
                self.assertEqual(method, grove_password_session.METHOD)
                voter = nodes[target_id]
                with voter.connect(read_only=True) as db:
                    pair = configured(db, node_id)
                return grove_password_session.receive(voter, pair, params)

            with (patch.object(update_release, 'RELEASE_PUBLIC_KEY', publisher.public_key().public_bytes_raw()),
                  patch.object(grove_updates.UpdateCoordinator, '__init__', coordinator),
                  patch.object(PeerServices, 'call', call_in_fixture)):
                app = create_app(Config(panel.directory, origin, root / 'web', root / 'docker'))
                with TestClient(app, base_url=origin) as client:
                    headers = {'Origin': origin}
                    login = {'username': 'admin', 'password': fixture.password, 'code': TOTP(fixture.secret).now()}
                    response = client.post('/api/v1/auth/grove/member-login', headers=headers,
                                           json={**login, 'password': 'incorrect'})
                    self.assertEqual(response.status_code, 401)
                    response = client.post('/api/v1/auth/grove/member-login', headers=headers, json=login)
                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertTrue(response.json()['grove_management_ready'])
                    membership = response.json()['membership']
                    self.assertRegex(membership['person_id'], r'^pid1-[a-f0-9]{48}$')
                    self.assertEqual(membership['member_id'], fixture.users[0]['id'])
                    self.assertEqual(membership['realm_id'], fixture.realm['id'])
                    self.assertEqual(membership['role'], 'node_admin')
                    self.assertEqual(client.get('/api/v1/session').json()['membership'], membership)
                    users = client.get('/api/v1/grove').json()['users']
                    self.assertEqual(next(u for u in users if u['name'] == 'admin')['person_id'], membership['person_id'])
                    self.assertNotIn('users', client.get('/api/v1/auth/grove/info').json())
                    headers['X-CSRF-Token'] = response.json()['csrf_token']
                    token = client.cookies.get(auth.COOKIE)
                    response = client.post('/api/v1/grove/updates', headers=headers,
                                           json={'tag': release['tag'], 'commit': release['commit']})
                    self.assertEqual(response.status_code, 202, response.text)
                    group = json.loads((panel.directory / 'grove-updates/group.json').read_bytes())
                    proof = group['identity']
                    with receiver.connect(read_only=True) as db:
                        pair = configured(db, node_id)
                        for scope in ('services', 'service-control', 'updates', 'terminal', 'deployment',
                                      'seed', 'voters', 'accounts', 'identity'):
                            GroveServiceAdmin.from_wire(receiver.identity()[0], pair, proof, scope).require(db)
                    actor = auth.actor_for(panel, token, 'testclient')
                    self.assertEqual(source_grant(panel, node_id, None, actor, 'terminal'), proof)
                    self.assertEqual(client.delete('/api/v1/session', headers=headers).status_code, 204)
                    self.assertFalse(grove_authorization.service_session_path(panel, actor).exists())
                    self.assertIsNone(auth.actor_for(panel, token, 'testclient'))
                    if new_member:
                        with panel.connect(read_only=True) as db:
                            self.assertEqual(db.execute('SELECT count(*) FROM grove_login_verifier').fetchone()[0], 0)

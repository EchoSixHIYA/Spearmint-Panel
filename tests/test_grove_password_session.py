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

from spearmint import auth, grove_authorization, grove_password_session, grove_updates, grove_voters, update_release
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
    def test_same_login_survives_successive_voter_changes_without_extending_access(self):
        with TemporaryDirectory() as tmp:
            f = VoterFixture(Path(tmp), new_count=2)
            panel, receiver = f.states[:2]
            source = panel.identity()[0]
            service = f.service()
            remote = service.remote
            call = remote.call

            async def dispatch(node, method, params, **kwargs):
                if method != grove_password_session.METHOD:
                    return await call(node, method, params, **kwargs)
                voter = f.services[node].state
                with voter.connect(read_only=True) as db:
                    pair = configured(db, source)
                return grove_password_session.receive(voter, pair, params)

            remote.call = dispatch
            code = TOTP(f.secret).now()
            (token, _), _ = grove_password_session.begin(panel, 'admin', f.password, code, '127.0.0.1')
            self.assertTrue(asyncio.run(grove_password_session.authorize(panel, remote, token, 'admin', f.password, code)))
            actor = auth.actor_for(panel, token, '127.0.0.1')
            original = source_grant(panel, source, None, actor, 'voters')
            issued = grove_authorization.unsigned(original['grant'])
            self.assertEqual(len(original['login_votes']), 2)
            remote.call = call  # No further password verification is available.
            gather = service.gather

            async def during_propagation(nodes, params):
                if params['action'] == 'apply':
                    self.assertEqual(source_grant(panel, source, None, actor, 'voters'), previous)
                return await gather(nodes, params)

            service.gather = during_propagation
            for target, desired, count in [(f.new, True, 4), (f.all_states[-1], True, 5), (f.new, False, 4)]:
                node = target.identity()[0]
                before = grove_voters.status(panel)
                previous = source_grant(panel, source, None, actor, 'voters')
                job = asyncio.run(service.request(actor, node, desired, expected=before['configuration']))
                self.assertTrue(asyncio.run(service.change(node, desired, previous, before['configuration'])))
                service.outcome(job['id'], 'succeeded')
                f.renew_all()
                after = grove_voters.status(panel)
                self.assertEqual(len(after['voters']), count)
                proof = source_grant(panel, source, None, actor, 'updates')
                grant = grove_authorization.unsigned(proof['grant'])
                self.assertEqual(grant, {**issued, 'configuration': after['configuration']})
                with receiver.connect(read_only=True) as db:
                    grove_authorization.verify(db, proof, source, 'voters')
                    with self.assertRaises(PeerError):
                        grove_authorization.verify(db, previous, source, 'voters')
                    with self.assertRaises(PeerError):
                        grove_authorization.verify(db, proof, source, 'voters', at=issued['session_until'])
                    with self.assertRaises(PeerError):
                        grove_authorization.verify(db, {**proof, 'login_votes': proof['login_votes'][:2]}, source, 'voters')
            with self.assertRaises(PeerError):
                grove_password_session.stage_successor(panel, previous, grant, after['voters'], [proof['login_votes'][0]] * 3)
            auth.logout(panel, actor)
            grove_password_session.stage_successor(panel, previous, grant, after['voters'], proof['login_votes'])
            self.assertFalse(grove_authorization.service_session_path(panel, actor).exists())

    def test_http_login_starts_group_update_and_reuses_management_session(self):
        self.check_management_session(new_member=False)

    def test_profile_only_panel_manages_voters_without_storing_credentials(self):
        self.check_management_session(new_member=True)

    def test_new_login_after_voter_turnover_starts_group_update(self):
        for profile in (False, True):
            with self.subTest(profile_only=profile):
                self.check_management_session(new_member=profile, rotate=True)

    def test_voter_requires_fresh_checks_from_independent_identity_majority(self):
        with TemporaryDirectory() as tmp:
            f = VoterFixture(Path(tmp), new_count=2)
            panel, witness, second = f.states
            for target in [f.new, f.all_states[-1], witness, second]:
                self.assertTrue(asyncio.run(f.service().change(target.identity()[0], target not in f.states, f.identity)))
                f.renew_all()
            code = TOTP(f.secret).now()
            (token, _), _ = grove_password_session.begin(panel, 'admin', f.password, code, '127.0.0.1')
            actor = auth.actor_for(panel, token, '127.0.0.1')
            request, anchor, votes = grove_password_session.request_for(panel, actor)
            with f.new.connect(read_only=True) as db:
                pair = configured(db, panel.identity()[0])

            def confirm(checks, **change):
                return grove_password_session.receive(f.new, pair, {'request': request | change, 'checks': checks})

            local, first, other = [grove_password_session.ballot(n, request, grove_password_session.CHECK)
                                   for n in f.states]
            self.assertEqual(votes, [])
            self.assertIn('vote', confirm([first, other]))
            ordinary = grove_password_session.ballot(panel, request)
            for checks in ([local, local], [ordinary, first], [local], []):
                with self.assertRaises(PeerError):
                    confirm(checks)
            for change in ({'nonce': '0' * 32}, {'session': '1' * 64}, {'configuration': '2' * 64}):
                with self.assertRaises(PeerError):
                    confirm([local, first], **change)
            self.assertFalse(grove_authorization.verified_login_votes(anchor, request, [local, first]))
            vote = confirm([local, first])['vote']
            self.assertIn(f.new.identity()[0], grove_authorization.verified_login_votes(anchor, request, [vote]))
            with f.new.connect(write=True) as db:
                db.execute("INSERT INTO mesh_quarantine(node_id, recorded_at, reason) VALUES (?,1,'isolated')",
                           (witness.identity()[0],))
            with self.assertRaises(PeerError):
                confirm([local, first])
            self.assertIn('vote', confirm([local, other]))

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
                self.assertIn(target, {fixture.all_states[i].identity()[0] for i in (0, 3, 5)})
                voter = fixture.services[target].state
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

    def check_management_session(self, *, new_member, rotate=False):
        work = Path.cwd() / 'work/tmp/grove-password-session'
        work.mkdir(parents=True, exist_ok=True)
        with TemporaryDirectory(dir=work) as tmp:
            root = Path(tmp)
            fixture = VoterFixture(root, new_count=3 if rotate else 1)
            panel, receiver = fixture.states[:2]
            if rotate:
                for target in [*fixture.all_states[3:], *fixture.states[1:], fixture.states[0]]:
                    self.assertTrue(asyncio.run(fixture.service().change(target.identity()[0], target not in fixture.states,
                                                                        fixture.identity)))
                    fixture.renew_all()
                receiver = fixture.all_states[-1]
            if new_member:
                panel = fixture.new
            node_id = panel.identity()[0]
            nodes = {state.identity()[0]: state for state in fixture.all_states}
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
                if voter not in fixture.states:
                    self.assertFalse({'username', 'password', 'code'} & params.keys())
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
                    if rotate:
                        roster = grove_voters.status(panel)['voters']
                        votes = grove_authorization.verified_login_votes({'voters': roster},
                            grove_authorization.unsigned(proof['grant']), proof['login_votes'])
                        self.assertEqual(len(votes), 2)
                        self.assertTrue(set(fixture.voters).isdisjoint(votes))
                        if not new_member:
                            service = fixture.service()
                            fixture.reachable.difference_update(s.identity()[0] for s in fixture.states[1:])
                            with self.assertRaises(PeerError) as blocked:
                                asyncio.run(service.change(fixture.states[0].identity()[0], True, proof))
                            self.assertEqual(blocked.exception.code, 'GROVE_LOGIN_QUORUM')
                            self.assertEqual(grove_voters.status(panel)['voters'], roster)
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

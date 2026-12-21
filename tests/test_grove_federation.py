from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
from pyotp import TOTP

from spearmint import auth, grove_login
from spearmint.app import create_app
from spearmint.config import Config
from spearmint import grove_federation as federation
from spearmint.peer.credentials import node_id
from spearmint.peer.protocol import PeerError
from test_grove_voters import VoterFixture


class FederationTests(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.local = node_id(Ed25519PrivateKey.generate().public_key())
        self.source = {'id': 'grv1-' + 'c' * 32, 'name': 'A'}
        self.target = {'id': 'grv1-' + 'b' * 32, 'name': 'B'}
        self.request = {'kind': 'invite', 'challenge': 'a' * 32, 'digest': 'd' * 64}
        self.request['attestation'] = federation.issue(self.request, self.source, 'https://localhost:18443', self.key)

    def test_verifies_the_node_even_for_a_localhost_panel(self):
        verified = federation.verify(self.request, self.target, self.local)
        self.assertEqual(verified, {'origin': 'https://localhost:18443', 'name': 'A',
                                    'realm': self.source['id'], 'node': node_id(self.key.public_key())})
        with self.assertRaises(PeerError):
            federation.verify(self.request, self.source, self.local)
        with self.assertRaises(PeerError):
            federation.verify(self.request, self.target, verified['node'])

    def test_attestation_is_specific_to_one_offer_and_description(self):
        for change in ({'kind': 'answer'}, {'challenge': 'b' * 32}, {'digest': 'e' * 64},
                       {'attestation': {}}, {'kind': 'merge'}, {'challenge': 3}):
            with self.subTest(change=change), self.assertRaises(PeerError):
                federation.verify({**self.request, **change}, self.target, self.local)
        self.request['attestation']['key'] = 'A' * 43
        with self.assertRaises(PeerError):
            federation.verify(self.request, self.target, self.local)

    def test_expired_invitation(self):
        with patch.object(federation, 'time', return_value=2**40), self.assertRaises(PeerError):
            federation.verify(self.request, self.target, self.local)

    def test_panel_proof_needs_admin_session_and_allows_distinct_localhost_nodes(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            fixture = VoterFixture(root)
            state = fixture.states[0]
            origin = 'https://localhost:18443'
            app = create_app(Config(state.directory, origin, root / 'web', root / 'docker'))
            client = TestClient(app, base_url=origin)
            self.addCleanup(client.close)
            url = '/api/v1/grove/federation'
            request = {**self.request, 'action': 'verify'}
            headers = {'Origin': origin}
            self.assertIn(client.post(url + '/proof', json=request, headers=headers).status_code, (401, 403))
            token, _ = grove_login.login(state, 'admin', fixture.password, TOTP(fixture.secret).now(), 'testclient')
            client.cookies.set(auth.COOKIE, token)
            fixture.authorize(state, auth.actor_for(state, token, 'testclient'))
            self.assertEqual(client.post(url + '/proof', json=request, headers=headers).status_code, 403)
            headers['X-CSRF-Token'] = client.get('/api/v1/session').json()['csrf_token']
            remote = client.post(url + '/proof', json=request, headers=headers)
            self.assertEqual(remote.status_code, 200, remote.text)
            signing = client.post(url + '/proof', json={**request, 'action': 'sign'}, headers=headers)
            self.assertEqual(signing.status_code, 200, signing.text)
            local = federation.verify({**self.request, 'attestation': signing.json()}, self.source, self.local)
            self.assertEqual(local['node'], state.identity()[0])

            # Browser pairing is kept for merging, with no temporary service sharing or export API.
            routes = {route.path for route in app.routes}
            self.assertNotIn(url, routes)
            self.assertNotIn('/api/v1/service-exports/{action}', routes)
            self.assertIn('/api/v1/grove/grafts', routes)
            self.assertIn('/api/v1/service-clones', routes)

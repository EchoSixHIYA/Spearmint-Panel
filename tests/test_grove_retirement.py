"""Disposable signed Grove directories, in-memory links only."""
import asyncio
import time
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from pyotp import TOTP
from httpx2 import ASGITransport, AsyncClient
from spearmint import grove_password_session, grove_voters
from spearmint.app import create_app
from spearmint.config import Config
from spearmint.peer.pairing import configured
from spearmint.peer.services import PeerServices
from spearmint import grove_retirement as lifecycle
from spearmint.peer.protocol import PeerError
from test_grove_voters import VoterFixture


class RetirementTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.f = f = VoterFixture(Path(tmp.name))
        for state in f.all_states:
            with state.connect(write=True) as db:
                owner = f.owner.identity()[0]
                db.execute('INSERT INTO grove_member_departure VALUES (?,?)', (owner, '{}'))
                db.execute('UPDATE grove_member SET enabled=0 WHERE node_id=?', (owner,))
        self.svc = f.service()
        self.r = self.svc.retirement
        self.identity = f.identity
        self.target = f.new.identity()[0]

    def review(self, target='all'):
        view, _ = asyncio.run(self.r.preview(target, self.identity))
        self.assertTrue(view['passed'], view)
        return dict(target=target, review=view['review'], confirmation=view['name'], cleanup=lifecycle.UNINSTALL,
                    password=self.f.password, code=TOTP(self.f.secret).now())

    def begin(self, target='all'):
        return asyncio.run(self.r.begin(self.identity, self.review(target)))

    def advance(self):
        for member in self.f.services.values():
            member.retirement.job['until'] -= 61

    def assert_live(self):
        for state in self.f.all_states:
            self.assertFalse(lifecycle.retired(state))

    def test_single_member(self):
        plan = self.begin(self.target)
        self.advance()
        asyncio.run(self.r.finish(self.identity, plan))
        for state in self.f.all_states:
            self.assertEqual(lifecycle.retired(state), state == self.f.new)
            with state.connect(read_only=True) as db:
                self.assertFalse(db.execute('SELECT enabled FROM grove_member WHERE node_id=?',
                                            (self.target,)).fetchone()[0])

    def test_retiring_former_voter_moves_verifiers_without_replaying_totp(self):
        f = self.f
        target = f.states[1].identity()[0]
        for node, promote in ((self.target, True), (target, False)):
            self.assertTrue(asyncio.run(self.svc.change(node, promote, f.identity)))
            f.renew_all()
        self.identity = f.identity
        plan = self.begin(target)
        self.assertNotIn(target, plan['voters'])
        self.assertIn(target, plan['validators'])
        self.advance()
        asyncio.run(self.r.finish(self.identity, plan))
        with f.new.connect(read_only=True) as db:
            self.assertGreater(db.execute('SELECT last_step FROM grove_login_verifier WHERE user_id=?',
                                         (f.users[0]['id'],)).fetchone()[0], 0)
            from spearmint import grove_continuity, grove_identity_pool as pool
            anchor = grove_continuity.read_anchor(db)[1]
            self.assertFalse(grove_continuity.admitted(db, anchor, target))
            self.assertIn(self.target, pool.for_account(db, anchor, f.users[0]['id'])['_identity_nodes'])

    async def http_flow(self, *, wait=False):
        origin = 'https://localhost:18443'
        state = self.r.state
        fixture = self.f
        async def work(remote, fn, *args, **kw):
            return fn(*args)

        async def call(remote, node, method, params, **kw):
            if method == grove_password_session.METHOD:
                voter = fixture.services[node].state
                with voter.connect(read_only=True) as db:
                    pair = configured(db, remote.local_id)
                return grove_password_session.receive(voter, pair, params)
            self.assertEqual(method, grove_voters.METHOD)
            return await self.svc.rpc(node, params)

        root = state.directory.parent
        with patch.object(PeerServices, 'work', work), patch.object(PeerServices, 'call', call):
            app = create_app(Config(state.directory, origin, root / 'web', root / 'docker'))
            fixture.services[self.r.local] = app.state.retirement.service
            async with AsyncClient(transport=ASGITransport(app=app), base_url=origin) as client:
                url = '/api/v1/grove/retirement'
                headers = {'Origin': origin}
                mfa = TOTP(fixture.secret)
                login = await client.post('/api/v1/auth/grove/member-login', headers=headers,
                    json=dict(username='admin', password=fixture.password, code=mfa.at(time.time()-30)))
                self.assertEqual(login.status_code, 200, login.text)
                missing_csrf = await client.post(url + '/preview', headers=headers, json={'target': 'all'})
                self.assertEqual(missing_csrf.status_code, 403)
                headers['X-CSRF-Token'] = login.json()['csrf_token']
                response = await client.post(url + '/preview', headers=headers, json={'target': 'all'})
                self.assertEqual(response.status_code, 200, response.text)
                report = response.json()
                self.assertTrue(report['passed'], report)
                body = dict(target='all', confirmation=report['name'], review=report['review'], cleanup=lifecycle.UNINSTALL,
                            password=fixture.password, code=mfa.now())
                response = await client.post(url + '/begin', headers=headers, json=body)
                self.assertEqual(response.status_code, 200, response.text)
                status = (await client.get(url)).json()
                self.assertEqual(status['phase'], 'cooling')
                self.assertNotIn(fixture.password, str(status))
                if wait:
                    await asyncio.wait_for(app.state.retirement.task, 90)
                    self.assertTrue(all(lifecycle.retired(s) for s in fixture.all_states))
                    self.assertEqual((await client.get(url)).status_code, 410)
                else:
                    response = await client.post(url + '/cancel', headers=headers, json={'id': status['id']})
                    self.assertEqual(response.json()['phase'], 'cancelled')
                    self.assert_live()

    def test_admin_http_review_and_cancel(self):
        asyncio.run(self.http_flow())

    def test_offline_member_blocks_preflight_and_voter_cannot_depart(self):
        self.f.reachable.remove(self.target)
        report, _ = asyncio.run(self.r.preview('all', self.identity))
        self.assertFalse(report['passed'])
        self.assertTrue(next(row['blockers'] for row in report['rows'] if row['node'] == self.target))
        with self.assertRaisesRegex(PeerError, '投票'):
            asyncio.run(self.r.preview(self.f.states[1].identity()[0], self.identity))
        self.assert_live()

    def test_admin_on_another_member_can_veto(self):
        plan = self.begin()
        member = self.f.service(1).retirement
        identity = self.f.authorize(member.state, scopes=['voters'])
        asyncio.run(member.cancel(identity, plan))
        self.assertTrue(all(s.retirement.status()['phase'] == 'cancelled' for s in self.f.services.values()))
        with self.assertRaises(PeerError):
            asyncio.run(self.r.finish(self.identity, plan))
        self.assert_live()

    def test_offline_during_countdown(self):
        plan = self.begin()
        self.advance()
        self.f.reachable.remove(self.target)
        with self.assertRaises(PeerError):
            asyncio.run(self.r.finish(self.identity, plan))
        self.assert_live()

    def test_unsupported_program_and_post_review_changes(self):
        from spearmint.catalog import register
        import sys
        body = self.review()
        register(self.f.new, 'process', 'model', '',
                 {'argv': [sys.executable, '-c', 'pass'], 'cwd': str(self.f.new.directory),
                  'stop_timeout': 3}, managed=True)
        report, _ = asyncio.run(self.r.preview('all', self.identity))
        self.assertFalse(report['passed'])
        self.assertIn('model', str(report['rows']))
        with self.assertRaises(PeerError):
            asyncio.run(self.r.begin(self.identity, body))
        self.assert_live()

    def test_verification_is_mandatory(self):
        body = self.review()
        wrong = '123456' if body['code'] != '123456' else '654321'
        for change in [dict(confirmation=body['confirmation'] + ' '), dict(password='bad'), dict(code=wrong)]:
            with self.subTest(field=list(change)), self.assertRaises(PeerError):
                asyncio.run(self.r.begin(self.identity, body | change))
            self.assertIsNone(self.r.job)
        self.assert_live()

    def test_no_grant_replay_or_scope_change(self):
        body = self.review()
        plan = asyncio.run(self.r.begin(self.identity, body))
        with self.assertRaises(PeerError):
            self.r.handle(None, dict(phase='commit', target='all', identity=self.identity, proofs={},
                                     plan=plan | {'target': self.target}))
        asyncio.run(self.r.cancel(self.identity, plan))
        with self.assertRaises(PeerError):
            asyncio.run(self.r.begin(self.identity, body))
        self.assert_live()

    def test_restart_loses_pending_consent(self):
        plan = self.begin()
        self.advance()
        owner = self.f.services[self.target]
        owner.retirement = lifecycle.Retirement(owner)
        with self.assertRaises(PeerError):
            asyncio.run(self.r.finish(self.identity, plan))
        self.assert_live()

    def test_no_success_claim_on_lost_ack(self):
        plan = self.begin()
        self.advance()
        gather = self.svc.gather
        async def lose_reply(nodes, params):
            if params['phase'] == 'commit':
                return await gather(set(nodes) - {self.target}, params) | {self.target: None}
            return await gather(nodes, params)
        with patch.object(self.svc, 'gather', lose_reply):
            result = asyncio.run(self.r.finish(self.identity, plan))
        self.assertEqual(result['missing'], [self.target])
        self.assertEqual(result['phase'], 'unconfirmed')
        self.assertFalse(lifecycle.retired(self.r.state))
        self.assertFalse(lifecycle.retired(self.f.new))

    def test_full_cooldown_and_preserved_workloads(self):
        files = []
        for state in self.f.all_states:
            for name in ['workloads', 'service-apps', 'service-commands', 'service-envs', 'backup', 'unknown']:
                path = state.directory / name / 'keep.txt'
                path.parent.mkdir(exist_ok=True)
                path.write_text('business')
                files.append(path)
        plan = self.begin()
        self.assertEqual(self.r.status()['phase'], 'cooling')
        with self.assertRaises(PeerError):
            asyncio.run(self.r.finish(self.identity, plan))
        self.assert_live()
        self.advance()
        result = asyncio.run(self.r.finish(self.identity, plan))
        self.assertEqual(result['phase'], 'done')
        for state in self.f.all_states:
            self.assertTrue(lifecycle.retired(state))
            with state.connect(read_only=True) as db:
                self.assertFalse(db.execute('SELECT 1 FROM peer WHERE enabled').fetchone())
                self.assertFalse(db.execute('SELECT 1 FROM session').fetchone())
        self.assertTrue(all(p.read_text() == 'business' for p in files))

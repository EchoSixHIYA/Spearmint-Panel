import asyncio
from contextlib import closing
import json
import os
import sqlite3
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from spearmint import grove_retirement, grove_voters, retirement_cleanup as cleanup, retirement_host
from spearmint.cli import PanelServer
from spearmint.state import StateError, audit
import test_grove_retirement as fixtures


class CleanupTest(unittest.TestCase):
    def setUp(self):
        self.case = c = fixtures.RetirementTest()
        c.setUp()
        self.addCleanup(c.doCleanups)
        self.state = c.f.new

    def commit(self, target='all'):
        plan = self.case.begin(target)
        self.case.advance()
        asyncio.run(self.case.r.finish(self.case.identity, plan))
        return plan

    def test_all_retired_and_preservation(self):
        c = self.case
        state = self.state
        expected = {}
        for name in ('workloads/commands/service.cmd', 'workloads/data/volume/db',
                     'service-apps/legacy/server', 'service-envs/legacy/.env', 'service-commands/old.sh',
                     'backups/archive.zip', 'before-grove-x/state.sqlite3', 'other/secret.key',
                     'service-deployments/trace.log', 'windows-services.json', 'panel-tls.pem',
                     'grove-updates/other.archive', 'config.toml', 'service-group-receipts.json'):
            path = state.directory / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(os.urandom(128))
            expected[path] = path.read_bytes()
        for name in ('grove-service-sessions/' + 'e'*64 + '.json', 'grove-updates/' + 'a'*64 + '.archive',
                     'seed-packages/spearmint-0.4.0-linux-arm64-abcde123.tar.gz', 'peer-runtime.json'):
            path = state.directory / name
            path.parent.mkdir(exist_ok=True, parents=True)
            path.write_bytes(b'cache')
        with state.connect(write=True) as db:
            audit(db, 'fixture', 'local', 'fixture.keep', '业务')
            spec = json.dumps({'volumes': ['keep-volume'], 'config': 'config.toml'})
            db.execute("INSERT INTO service VALUES (?, ?, 'fixture', 'docker', 'external', ?, 1, 1)",
                       ('a'*32, state.identity()[0], spec))
            db.execute("INSERT INTO operation VALUES ('op', ?, 'fixture', 'local', 'r', 'start', "
                       "'succeeded', 'retained', 1, 1)", ('a'*32,))
        plan = self.commit()
        for member in c.f.all_states:
            if not grove_retirement.retired(member):
                continue
            with member.connect(read_only=True) as db:
                before = [tuple(r) for r in db.execute('SELECT * FROM audit ORDER BY id')]
            removed = cleanup.panel_files(member)
            manager = c.f.services[member.identity()[0]].retirement
            self.assertTrue(manager.closed.is_set())
            app = SimpleNamespace(state=SimpleNamespace(retirement=manager, store=member,
                                                        installed_package=(None, None)))
            with (member.lock('server.lock', exclusive_now=True), patch('uvicorn.Server.run'),
                  patch('builtins.print')):
                PanelServer(SimpleNamespace(app=app)).run()
            self.assertTrue(grove_retirement.retired(member))
            self.assertTrue(all(not path.exists() for path in removed))
            with closing(sqlite3.connect(member.retirement_history)) as db:
                saved, panel, app = db.execute('SELECT * FROM retirement').fetchone()
                self.assertEqual((panel, app), ('removed', 'source'))
                _, data = grove_voters.verified_node(grove_retirement.RECEIPT, json.loads(saved))
                self.assertEqual(data['id'], plan['id'])
                self.assertEqual(before, db.execute('SELECT * FROM audit ORDER BY id').fetchall())
                tables = {r[0] for r in db.execute('SELECT name FROM sqlite_master')}
                self.assertFalse(tables & {'session', 'panel_account', 'grove_login_verifier', 'panel_totp'})
                self.assertTrue({'service', 'operation', 'peer_operation_audit'} <= tables)
                if member == state:
                    self.assertEqual(db.execute('SELECT spec FROM service').fetchone()[0], spec)
                    self.assertEqual(db.execute('SELECT message FROM operation').fetchone()[0], 'retained')
            with self.assertRaises(StateError):
                member.initialize(lambda: 'unused')
            retirement_host.deactivate(member)
            self.assertFalse(member.database.exists())
        self.assertTrue(state.retirement_history.exists())
        for path, contents in expected.items():
            self.assertEqual(path.read_bytes(), contents)

    def test_single_member_failure_boundaries(self):
        state = self.state
        callback = Mock(return_value='source')
        c = self.case
        old = c.review(c.target)
        old.pop('cleanup')
        with self.assertRaises(fixtures.PeerError):
            asyncio.run(c.r.begin(c.identity, old))
        self.commit(c.target)
        other = c.r.state
        with self.assertRaises(StateError):
            cleanup.finalize(other, callback)
        self.assertFalse(other.retirement_history.exists())
        self.assertTrue(other.key_path.exists())
        self.assertTrue(other.database.exists())
        with patch.object(cleanup.os, 'link', side_effect=OSError('publication failed')):
            with self.assertRaises(OSError):
                cleanup.finalize(state, callback)
        self.assertFalse(state.retirement_history.exists())
        self.assertTrue(state.database.exists() and state.key_path.exists())
        with state.connect(write=True) as db:
            saved = grove_voters.local_state(db)
            original = saved.pop('last_retirement')
            grove_voters.save_local_state(db, saved)
        with self.assertRaises(StateError):
            cleanup.finalize(state, callback)
        with state.connect(write=True) as db:
            saved['last_retirement'] = original
            grove_voters.save_local_state(db, saved)
        alias = state.directory / 'peer-runtime.json'
        business = state.directory / 'external-file'
        business.write_bytes(b'unrelated')
        os.link(business, alias)
        with self.assertRaises(StateError):
            cleanup.finalize(state, callback)
        self.assertEqual(business.read_bytes(), b'unrelated')
        alias.unlink()
        callback.assert_not_called()
        self.assertEqual(cleanup.finalize(state, callback), ('removed', 'source'))
        callback.assert_called_once_with(state)
        self.assertFalse(grove_retirement.retired(other))

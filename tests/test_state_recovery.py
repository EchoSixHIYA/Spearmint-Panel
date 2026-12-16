from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from spearmint.state import State, StateError


class StartupRecoveryTest(unittest.TestCase):
    def test_crash_during_write_recovers_before_read_only_identity_check(self):
        with TemporaryDirectory() as root:
            state = State(Path(root) / 'state')
            expected = state.initialize(lambda: 'fixture')
            with state.connect(write=True) as db:
                db.execute("CREATE TABLE fixture (id INTEGER PRIMARY KEY, body BLOB)")
                db.executemany("INSERT INTO fixture VALUES (?, zeroblob(4096))", [(i,) for i in range(200)])
            crash = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1])
db.execute("PRAGMA journal_mode=DELETE")
db.execute("PRAGMA cache_size=4")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE node SET node_id='uncommitted'")
db.execute("UPDATE fixture SET body=randomblob(4096)")
os._exit(73)
"""
            process = subprocess.run([sys.executable, '-B', '-c', crash, str(state.database)], timeout=30)
            self.assertEqual(process.returncode, 73)
            with self.assertRaises(sqlite3.OperationalError) as error:
                state.verify()
            self.assertEqual(error.exception.sqlite_errorcode & 255, sqlite3.SQLITE_READONLY)
            with state.lock('server.lock', exclusive_now=True):
                state.recover_interrupted_write()
                self.assertEqual(state.verify(), expected)
                with state.connect(read_only=True) as db:
                    self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0], 'ok')
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM fixture WHERE body=zeroblob(4096)").fetchone()[0], 200)
                state.recover_interrupted_write()
                self.assertEqual(state.verify(), expected)

    def test_never_creates_or_replaces_missing_database(self):
        with TemporaryDirectory() as root:
            state = State(Path(root) / 'state')
            state.prepare_directory()
            state.recover_interrupted_write()
            journal = state.directory / 'state.sqlite3-journal'
            journal.write_bytes(b'orphan')
            with self.assertRaises((StateError, FileNotFoundError)):
                state.recover_interrupted_write()
            self.assertFalse(state.database.exists())
            self.assertEqual(journal.read_bytes(), b'orphan')

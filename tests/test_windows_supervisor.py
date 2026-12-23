"""Verify Windows native workload recovery using real locked files and job objects."""
from dataclasses import replace
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from spearmint.catalog import register
from spearmint.drivers import Observation
from spearmint.host import HostError
from spearmint.native_process import NativeProcessDriver, find_windows_supervisor, starting_status, write_status
from spearmint.service_command import command_spec
from spearmint.state import State


@unittest.skipUnless(sys.platform == 'win32', 'Windows native workloads')
class WindowsSupervisorTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.state = State(Path(temp.name) / 'state with spaces')
        self.state.initialize(lambda: 'supervisor fixture')
        spec = command_spec(f'"{sys.executable}" -u -c "import time; time.sleep(90)"',
                            None, 5, None, state=self.state)
        self.service = register(self.state, 'process', 'test', '', spec, managed=True)
        self.driver = NativeProcessDriver(self.state)
        self.path = self.driver.directory(self.service) / 'status.json'

    def launch(self):
        self.driver.start(self.service)
        original = json.loads(self.path.read_bytes())
        def cleanup():
            if self.driver.children[self.service.id].poll() is None:
                write_status(self.path, original)
                self.driver.stop(self.service)
        self.addCleanup(cleanup)
        return original

    def test_restart_after_boot_estimate_drift_and_lost_status(self):
        original = self.launch()
        panel = NativeProcessDriver(self.state)
        with patch('spearmint.native_process.boot_id', return_value='drifted'):
            self.assertEqual(panel.inspect(self.service).status, 'running')
        # An older panel wrote a new guardian PID before it failed to acquire the lock.
        stale = {**original, 'instance': 'b'*32, 'guardian_start': 'wrong birth', 'pid': 0,
                 'child_start': '', 'status': 'starting'}
        write_status(self.path, stale)
        recovered = panel.inspect(self.service)
        self.assertEqual((recovered.status, recovered.instance, recovered.pid),
                         ('running', original['instance'], original['pid']))
        self.assertEqual(json.loads(self.path.read_bytes()), stale)
        with patch('spearmint.native_process.find_windows_supervisor', side_effect=AssertionError):
            self.assertEqual(panel.inspect(self.service), recovered)
            with self.assertRaises(HostError):
                panel.start(self.service)
            with self.assertRaises(HostError):
                panel.prepare_change(self.service)
        panel.apply(self.service, 'restart', recovered)
        self.addCleanup(panel.stop, self.service)
        restarted = panel.inspect(self.service)
        self.assertEqual(restarted.status, 'running')
        self.assertNotEqual(restarted.instance, original['instance'])
        self.driver.children[self.service.id].wait(timeout=5)

    def test_losing_launch_cannot_overwrite_live_instance_or_stop_request(self):
        original = self.launch()
        stop = self.path.with_name('stop.json')
        write_status(stop, {'instance': 'unrelated'})
        other = NativeProcessDriver(self.state)
        with patch.object(other, 'observe', return_value=Observation('stopped')):
            with self.assertRaisesRegex(HostError, 'Native supervisor could not start'):
                other.start(self.service)
        self.assertEqual(json.loads(self.path.read_bytes()), original)
        self.assertEqual(json.loads(stop.read_bytes()), {'instance': 'unrelated'})

    def test_wrong_script_and_unverified_lock_cannot_be_adopted(self):
        with self.state.lock(f'workload-supervisor-{self.service.id}.lock', exclusive_now=True):
            self.assertEqual(self.driver.inspect(self.service).status, 'unknown')
        self.assertEqual(self.driver.inspect(self.service).status, 'stopped')
        self.launch()
        wrong = replace(self.service, spec={**self.service.spec, 'command_script': 'unrelated.cmd'})
        self.assertIsNone(find_windows_supervisor(self.state, wrong))
        self.path.unlink()
        self.assertEqual(self.driver.inspect(self.service).status, 'running')

    def test_lost_supervisor_without_lock_still_fails(self):
        import os
        record = starting_status(self.service, 'b' * 32, os.getpid())
        record['guardian_start'] = 'different process'
        write_status(self.path, record)
        with patch('spearmint.native_process.boot_id', return_value=record['boot']):
            self.assertEqual(self.driver.inspect(self.service).status, 'failed')
        with patch('spearmint.native_process.boot_id', return_value='different boot'):
            self.assertEqual(self.driver.inspect(self.service).status, 'stopped')

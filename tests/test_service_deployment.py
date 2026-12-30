"""Deployment lifecycle checks using isolated workloads and a simulated Docker engine."""
from dataclasses import replace
from io import BytesIO
import json
import os
from pathlib import Path
import stat
import subprocess
from tempfile import TemporaryDirectory
import time
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4
import zipfile
from hashlib import sha256
import socket

from spearmint import auth
from spearmint.catalog import get_service, list_services
from spearmint.control import Controller
from spearmint.drivers import Observation
from spearmint.host import HostError
from spearmint.peer.protocol import PeerError, wire_b64
from spearmint.peer.service_setup import LocalAdmin
from spearmint.service_details import update_service_details
from spearmint.service_artifacts import docker_arguments
from spearmint.service_deployment import ServiceDeployments
from spearmint.native_process import process_driver
from spearmint.state import State


class Driver:
    def __init__(self):
        self.states = {}
        self.actions = []

    def inspect(self, service):
        return Observation(self.states.get(service.target, 'stopped'))

    def apply(self, service, action, before):
        self.actions.append((service.target, action))
        if action == 'start' and 'exit 42' in service.spec.get('command', ''):
            self.states[service.target] = 'failed'
            raise HostError('example startup exited with 42')
        self.states[service.target] = 'running' if action == 'start' else 'stopped'


class DeploymentTest(unittest.TestCase):
    def setUp(self):
        temporary = Path.cwd() / 'work/tmp/service-deployment/tests'
        temporary.mkdir(parents=True, exist_ok=True)
        self.temp = TemporaryDirectory(dir=temporary)
        self.root = Path(self.temp.name)
        self.state = State(self.root / 'state')
        self.node = self.state.initialize(lambda: 'deployment fixture')
        with self.state.connect(write=True) as db:
            account = auth.bootstrap_account(db)
            token, csrf = auth.issue_session(db, account, 'fixture', int(time.time()))
        self.actor = LocalAdmin(auth.Actor('admin', 'fixture', auth.digest(token), csrf, account['id'], 'admin', 'node_admin'))
        self.driver = Driver()
        self.controller = Controller(self.state, {'process': self.driver, 'docker': self.driver})
        self.manager = ServiceDeployments(self.state, self.node, self.controller, self.root / 'docker.sock')
        self.created = []
        self.names = {}
        self.removed = []

    def tearDown(self):
        self.manager.shutdown()
        self.temp.cleanup()

    def archive(self, version):
        data = BytesIO()
        with zipfile.ZipFile(data, 'w') as archive:
            archive.writestr('my app/app.py', f'print("{version}")\n')
        return data.getvalue()

    def begin(self, kind='package', command='python app.py', service=None, data=None, options=None, directory=None):
        data = self.archive('v1') if data is None and kind == 'package' else data or b''
        body = {'job': uuid4().hex, 'kind': kind, 'name': service.name if service else 'Example service', 'command': command,
                'service_id': service.id if service else None, 'version': service.version if service else None,
                'filename': 'app.zip' if data else '', 'size': len(data)}
        if options is not None:
            body['options'] = options
        if directory is not None:
            body['directory'] = str(directory)
        job = self.manager.request(self.actor, 'begin', body)
        self.assertEqual(job, self.manager.request(self.actor, 'begin', body))
        for offset in range(0, len(data), 8192):
            part = {'job': job['id'], 'offset': offset, 'data': wire_b64(data[offset:offset + 8192])}
            accepted = self.manager.request(self.actor, 'write', part)
            self.assertEqual(accepted['offset'], self.manager.request(self.actor, 'write', part)['offset'])
        return job['id']

    def launch(self, identifier):
        self.manager.request(self.actor, 'launch', {'job': identifier})
        self.manager.workers[identifier].join(timeout=60)
        self.assertFalse(self.manager.workers[identifier].is_alive())
        return self.manager.request(self.actor, 'status', {'job': identifier})

    def service(self, identifier):
        with self.state.connect() as db:
            return get_service(db, identifier)

    @unittest.skipUnless(sys.platform == 'linux', 'Linux package executable permissions')
    def test_linux_package_starts_its_named_binary_without_chmod(self):
        data = BytesIO()
        with zipfile.ZipFile(data, 'w') as archive:
            for name, content in {
                'archive/bin folder/frps': '#!/bin/sh\ntest "$1" = "-c" && test -r "$2" && printf "started"',
                'archive/bin folder/frps.toml': 'bindPort = 7000',
                'archive/bin folder/unused': '#!/bin/sh\nexit 1',
            }.items():
                entry = zipfile.ZipInfo(name)
                entry.create_system = 0
                entry.external_attr = 0o100666 << 16
                archive.writestr(entry, content)
        apply = self.driver.apply

        def start(service, action, before):
            if action == 'start':
                result = subprocess.run(service.spec['argv'], cwd=service.spec['cwd'], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertEqual(result.stdout, b'started')
            apply(service, action, before)

        command = 'cd "bin folder" && MODE=fixture exec ./frps -c frps.toml'
        with patch.object(self.driver, 'apply', side_effect=start):
            result = self.launch(self.begin(command=command, data=data.getvalue()))
        self.assertEqual(result['status'], 'succeeded', result)
        cwd = Path(self.service(result['service_id']).spec['cwd']) / 'bin folder'
        self.assertEqual(stat.S_IMODE((cwd / 'frps').stat().st_mode), 0o766)
        for name in ('frps.toml', 'unused'):
            self.assertEqual(stat.S_IMODE((cwd / name).stat().st_mode), 0o666)

    def test_package_update_rollback_retention_and_data(self):
        first = self.launch(self.begin())
        self.assertEqual(first['status'], 'succeeded')
        original = self.service(first['service_id'])
        self.assertEqual((Path(original.spec['cwd']) / 'app.py').read_text(), 'print("v1")\n')
        app = self.manager.apps / original.spec['deployment']['app']
        (app / 'data' / 'important.txt').write_text('keep this')
        self.assertIn('SPMT_DATA_DIR', original.spec['script_source'])
        links = [{'label': 'Admin', 'url': 'http://localhost:8080/admin'}]
        original = update_service_details(self.state, original.id, self.actor.actor,
            name=original.name, endpoint=None, version=original.version, access_links=links)
        second = self.launch(self.begin(service=original, data=self.archive('v2')))
        self.assertEqual(second['status'], 'succeeded')
        current = self.service(original.id)
        self.assertEqual(current.version, 3)
        self.assertEqual(current.spec['access_links'], links)
        self.assertNotEqual(current.target, original.target)
        self.assertNotEqual(current.spec['cwd'], original.spec['cwd'])
        third = self.launch(self.begin(service=current, data=self.archive('v3')))
        self.assertEqual(third['status'], 'succeeded')
        self.assertFalse(Path(original.spec['cwd']).exists())
        self.assertEqual(len(list((app / 'releases').iterdir())), 2)
        rolled = self.launch(self.begin('rollback', '', self.service(original.id)))
        self.assertEqual(rolled['status'], 'succeeded')
        restored = self.service(original.id)
        self.assertEqual(restored.spec['cwd'], current.spec['cwd'])
        self.assertEqual(restored.version, 5)
        self.assertEqual(restored.spec['access_links'], links)
        self.assertEqual((app / 'data' / 'important.txt').read_text(), 'keep this')
        self.assertEqual(list(self.manager.root.glob('*.upload')), [])
        self.assertEqual(len(list_services(self.state)), 1)

    def test_failed_start_restores_running_original_and_receipt(self):
        original = self.launch(self.begin())
        before = self.service(original['service_id'])
        failed = self.launch(self.begin(command='exit 42', service=before, data=self.archive('v2')))
        self.assertEqual(failed['status'], 'failed')
        self.assertTrue(failed['rolled_back'])
        self.assertIn('exited with 42', failed['error'])
        after = self.service(before.id)
        self.assertEqual(after.spec, before.spec)
        self.assertEqual(after.version, 3)
        self.assertEqual(self.driver.inspect(after).status, 'running')
        with self.state.connect() as db:
            self.assertEqual(db.execute('SELECT status FROM operation WHERE id=?', (failed['id'],)).fetchone()[0], 'failed')

    def test_invalid_package_does_not_stop_existing_service(self):
        original = self.launch(self.begin())
        before = self.service(original['service_id'])
        actions = len(self.driver.actions)
        failed = self.launch(self.begin(service=before, data=b'not a zip file'))
        self.assertEqual(failed['status'], 'failed')
        self.assertEqual(len(self.driver.actions), actions)
        self.assertEqual(self.service(before.id), before)

    def test_command_update_keeps_code_directory_and_job_retry_is_idempotent(self):
        first = self.launch(self.begin())
        before = self.service(first['service_id'])
        identifier = self.begin('command', 'python app.py --new-flag', before)
        updated = self.launch(identifier)
        self.assertEqual(updated['status'], 'succeeded')
        after = self.service(before.id)
        self.assertEqual(after.spec['cwd'], before.spec['cwd'])
        self.assertTrue(Path(before.spec['cwd']).exists())
        self.assertEqual(self.manager.request(self.actor, 'launch', {'job': identifier})['status'], 'succeeded')
        history = self.manager.request(self.actor, 'history', {'service_id': before.id})
        self.assertTrue(history['can_rollback'])
        self.assertEqual(len(history['jobs']), 2)

    def test_upload_resume_after_manager_restart_and_cancellation(self):
        identifier = self.begin()
        before = self.manager.request(self.actor, 'status', {'job': identifier})
        manager = ServiceDeployments(self.state, self.node, self.controller, self.root / 'docker.sock')
        self.assertEqual(before, manager.request(self.actor, 'status', {'job': identifier}))
        result = manager.request(self.actor, 'cancel', {'job': identifier})
        self.assertEqual(result['status'], 'cancelled')
        self.assertFalse((manager.root / (identifier + '.upload')).exists())

    def test_stale_service_revision_rejected_before_stop(self):
        first = self.launch(self.begin())
        before = self.service(first['service_id'])
        identifier = self.begin(service=before)
        with self.state.connect(write=True) as db:
            db.execute('UPDATE service SET version=version+1 WHERE id=?', (before.id,))
        actions = len(self.driver.actions)
        result = self.launch(identifier)
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(len(self.driver.actions), actions)

    def test_interrupted_switch_is_recovered_on_panel_restart(self):
        first = self.launch(self.begin())
        before = self.service(first['service_id'])
        identifier = self.begin(service=before, data=self.archive('interrupted'))
        with patch.object(self.manager, 'wait_running', side_effect=SystemExit):
            interrupted = self.launch(identifier)
        self.assertEqual(interrupted['status'], 'deploying')
        self.assertNotEqual(self.service(before.id).spec, before.spec)
        self.manager.recover()
        recovered = self.manager.request(self.actor, 'status', {'job': identifier})
        self.assertEqual(recovered['status'], 'failed')
        self.assertTrue(recovered['rolled_back'])
        self.assertEqual(self.service(before.id).spec, before.spec)
        self.assertEqual(self.driver.inspect(self.service(before.id)).status, 'running')

    def fake_docker(self, job, args):
        if args[:2] == ['image', 'pull']:
            return 'Downloaded image'
        if args[:2] == ['image', 'inspect']:
            return json.dumps({'Id': 'sha256:' + '1' * 64, 'Os': 'linux', 'Config': {'Volumes': {'/var/lib/app': {}}}})
        if args[:2] == ['container', 'create']:
            target = f'{len(self.created) + 1:064x}'
            self.created.append(target)
            self.names[target] = args[args.index('--name') + 1] if '--name' in args else 'generated-' + target[:8]
            Path(args[args.index('--cidfile') + 1]).write_text(target)
            return target
        if args[:2] == ['container', 'inspect']:
            if '{{json .Mounts}}' in args:
                return '[]'
            return '/' + self.names[args[-1]]
        if args[:2] == ['container', 'rename']:
            target, name = args[2:]
            if name in (value for key, value in self.names.items() if key != target):
                raise HostError('container name already in use')
            self.names[target] = name
            return ''
        if args[:2] == ['container', 'rm']:
            self.names.pop(args[-1], None)
            self.removed.append(args[-1])
            return ''
        raise AssertionError(args)

    def test_docker_deploy_update_and_explicit_rollback(self):
        with patch.object(self.manager, 'docker', side_effect=self.fake_docker):
            initial = self.launch(self.begin('docker', 'docker run -d --rm --name web -p 8080:80 nginx:v1'))
            self.assertEqual(initial['status'], 'succeeded', initial)
            before = self.service(initial['service_id'])
            updated = self.launch(self.begin('docker', 'docker run -d --name web -p 8080:80 nginx:v2', before))
            self.assertEqual(updated['status'], 'succeeded', updated)
            current = self.service(before.id)
            self.assertNotEqual(before.target, current.target)
            self.assertEqual(self.names[current.target], 'web')
            rolled = self.launch(self.begin('rollback', '', current))
            self.assertEqual(rolled['status'], 'succeeded', rolled)
            restored = self.service(before.id)
            self.assertEqual(restored.target, before.target)
            self.assertEqual(self.names[before.target], 'web')
            self.assertEqual(self.driver.inspect(restored).status, 'running')

    def test_docker_start_failure_recovers_name_and_previous_container(self):
        with patch.object(self.manager, 'docker', side_effect=self.fake_docker):
            initial = self.launch(self.begin('docker', 'docker run -d --name web nginx:v1'))
            before = self.service(initial['service_id'])
            failed = self.launch(self.begin('docker', 'docker run -d --name web nginx:v2 exit 42', before))
            self.assertEqual(failed['status'], 'failed', failed)
            self.assertTrue(failed['rolled_back'], failed)
            self.assertEqual(self.names[before.target], 'web')
            self.assertEqual(self.service(before.id).target, before.target)
            self.assertEqual(len(self.names), 1)

    def test_docker_command_preserves_image_arguments(self):
        args = docker_arguments('docker run -dit --rm --name web -e MODE=demo -p 8080:80 nginx sh -c "echo --detach"')
        self.assertNotIn('-d', args)
        self.assertIn('-it', args)
        self.assertNotIn('--rm', args)
        self.assertEqual(args[-3:], ['sh', '-c', 'echo --detach'])

    def test_docker_runner_streams_bounded_output(self):
        identifier = self.begin('command', 'echo example')
        job = self.manager.load(identifier)
        with patch('spearmint.service_deployment.local_docker_command', return_value=([sys.executable, '-c', 'print("x" * 30000); print("complete")'], os.environ.copy())):
            output = self.manager.docker(job, ['image', 'pull', 'fixture'])
        self.assertTrue(output.endswith('complete'))
        saved = self.manager.load(identifier)
        self.assertLessEqual(len(saved['log']), 12000)

    def test_docker_retains_only_one_previous_container(self):
        with patch.object(self.manager, 'docker', side_effect=self.fake_docker):
            first = self.launch(self.begin('docker', 'docker run -d --name web nginx:v1'))
            second = self.launch(self.begin('docker', 'docker run -d --name web nginx:v2', self.service(first['service_id'])))
            third = self.launch(self.begin('docker', 'docker run -d --name web nginx:v3', self.service(first['service_id'])))
            self.assertEqual(third['status'], 'succeeded', third)
            self.assertIn(self.created[0], self.removed)
            self.assertEqual(len(self.names), 2)

    def test_bulk_out_of_order_resume_and_content_cache(self):
        from spearmint.service_deployment import BULK_CHUNK
        data = self.archive('x' * (BULK_CHUNK * 5 + 31))
        identifier = uuid4().hex
        body = {'job': identifier, 'kind': 'package', 'name': 'Bulk service', 'command': 'echo deployed',
                'service_id': None, 'version': None, 'filename': 'app.zip', 'size': len(data), 'sha256': sha256(data).hexdigest()}
        self.manager.request(self.actor, 'begin', body)
        for index in (2, 0):
            offset = index * BULK_CHUNK
            chunk = data[offset:offset + BULK_CHUNK]
            self.manager.write_bytes(self.actor, identifier, offset, chunk, sha256(chunk).hexdigest())
        self.manager = ServiceDeployments(self.state, self.node, self.controller, self.root / 'docker.sock')
        status = self.manager.request(self.actor, 'status', {'job': identifier})
        self.assertEqual(status['received'], [0, 2])
        for index in range((len(data) + BULK_CHUNK - 1) // BULK_CHUNK):
            chunk = data[index * BULK_CHUNK:(index + 1) * BULK_CHUNK]
            self.manager.write_bytes(self.actor, identifier, index * BULK_CHUNK, chunk, sha256(chunk).hexdigest())
        result = self.launch(identifier)
        self.assertEqual(result['status'], 'succeeded', result)
        current = self.service(result['service_id'])
        cached = self.manager.request(self.actor, 'begin', {**body, 'job': uuid4().hex, 'service_id': current.id, 'version': current.version})
        self.assertEqual(cached['received_bytes'], len(data))
        self.assertEqual(cached['status'], 'ready')

    def test_dependency_prepare_failure_keeps_original_running(self):
        first = self.launch(self.begin(command='echo existing'))
        before = self.service(first['service_id'])
        count = len(self.driver.actions)
        failure = self.launch(self.begin(service=before, command='echo new', options={'runtime': 'none', 'prepare': 'exit 19'}))
        self.assertEqual(failure['status'], 'failed', failure)
        self.assertIn('19', failure['error'])
        self.assertEqual(len(self.driver.actions), count)
        self.assertEqual(self.service(before.id), before)
        self.assertEqual(self.driver.inspect(before).status, 'running')

    def test_failed_readiness_recovers_code_and_running_state(self):
        first = self.launch(self.begin(command='echo existing'))
        before = self.service(first['service_id'])
        with socket.socket() as unused:
            unused.bind(('127.0.0.1', 0))
            port = unused.getsockname()[1]
            result = self.launch(self.begin(service=before, command='echo new', options={'runtime': 'none', 'readiness': {'mode': 'tcp', 'port': port, 'timeout': 2, 'stable': 1}}))
        self.assertEqual(result['status'], 'failed', result)
        self.assertTrue(result['rolled_back'], result)
        self.assertIn('就绪检查超时', result['error'])
        self.assertEqual(self.service(before.id).spec, before.spec)
        self.assertEqual(self.driver.inspect(before).status, 'running')

    def test_data_links_keep_writes_across_update_rollback_and_cleanup(self):
        first = self.launch(self.begin(command='echo example', options={'runtime': 'none', 'data_paths': ['data', 'uploads']}))
        current = self.service(first['service_id'])
        original_cwd = Path(current.spec['cwd'])
        (original_cwd / 'data' / 'db.txt').write_text('database')
        (original_cwd / 'uploads' / 'image.txt').write_text('image')
        for version in ('v2', 'v3'):
            result = self.launch(self.begin(service=current, command='echo example', data=self.archive(version)))
            self.assertEqual(result['status'], 'succeeded', result)
            current = self.service(current.id)
            self.assertEqual((Path(current.spec['cwd']) / 'data' / 'db.txt').read_text(), 'database')
        self.assertFalse(original_cwd.exists())
        rolled = self.launch(self.begin('rollback', '', current))
        self.assertEqual(rolled['status'], 'succeeded', rolled)
        restored = self.service(current.id)
        self.assertEqual((Path(restored.spec['cwd']) / 'uploads' / 'image.txt').read_text(), 'image')
        self.assertEqual(len(list(self.manager.cache.glob('*.archive'))), 2)

    def test_mounts_preserve_previous_and_use_stable_image_volumes(self):
        from spearmint.deployment_runtime import container_data
        mounts = [{'Type': 'volume', 'Name': 'existing-db', 'Destination': '/db', 'RW': True},
                  {'Type': 'bind', 'Source': '/srv/config', 'Destination': '/config', 'RW': False}]
        image = {'Os': 'linux', 'Config': {'Volumes': {'/db': {}, '/cache': {}}}}
        result = container_data(['--volume', 'new:/cache'], mounts, image, 'app')
        self.assertIn('type=volume,source=existing-db,target=/db', result)
        self.assertIn('type=bind,source=/srv/config,target=/config,readonly', result)
        self.assertFalse(any('target=/cache' in arg for arg in result))
        self.assertEqual(result, container_data(['--volume', 'new:/cache'], mounts, image, 'app'))

    def test_command_preparation_clones_code_beside_nested_data(self):
        package = BytesIO()
        with zipfile.ZipFile(package, 'w') as archive:
            archive.writestr('storage/logic.py', 'print("code")')
            archive.writestr('storage/data/default.txt', 'packaged default')
            archive.writestr('app.py', 'print("application")')
        settings = {'runtime': 'none', 'data_paths': ['storage/data']}
        first = self.launch(self.begin(command='echo original', data=package.getvalue(), options=settings))
        before = self.service(first['service_id'])
        (Path(before.spec['cwd']) / 'storage/data/db.txt').write_text('persistent')
        result = self.launch(self.begin('command', 'echo updated', before, options={**settings, 'prepare': 'echo prepared'}))
        self.assertEqual(result['status'], 'succeeded', result)
        current = self.service(before.id)
        self.assertNotEqual(current.spec['cwd'], before.spec['cwd'])
        self.assertTrue((Path(current.spec['cwd']) / 'storage/logic.py').is_file())
        self.assertEqual((Path(current.spec['cwd']) / 'storage/data/db.txt').read_text(), 'persistent')

    def test_custom_deployment_directory_keeps_data_through_update_and_rollback(self):
        directory = self.root / 'user selected app'
        first = self.launch(self.begin(command='echo example', directory=directory))
        self.assertEqual(first['status'], 'succeeded', first)
        service = self.service(first['service_id'])
        self.assertTrue(Path(service.spec['cwd']).is_relative_to(directory))
        self.assertEqual(service.spec['deployment']['directory'], str(directory.resolve()))
        (directory / 'data/db.txt').write_text('keep custom data')
        for version in ('v2', 'v3'):
            result = self.launch(self.begin(service=service, command='echo example', data=self.archive(version)))
            self.assertEqual(result['status'], 'succeeded', result)
            service = self.service(service.id)
        rolled = self.launch(self.begin('rollback', '', service))
        self.assertEqual(rolled['status'], 'succeeded', rolled)
        self.assertEqual((directory / 'data/db.txt').read_text(), 'keep custom data')
        self.assertEqual(len(list((directory / 'releases').iterdir())), 2)
        self.assertTrue(self.manager.manifest(service.spec['deployment']['app'])['current'])

    def test_existing_directory_uses_registration_instead_of_deployment(self):
        directory = self.root / 'existing code'
        directory.mkdir()
        (directory / 'app.py').write_text('user owned')
        with self.assertRaisesRegex(PeerError, '登记已有代码'):
            self.begin(command='echo example', directory=directory)
        self.assertEqual(list(directory.iterdir()), [directory / 'app.py'])

    def test_failed_first_custom_deployment_can_retry_without_losing_data(self):
        directory = self.root / 'retry application'
        failed = self.launch(self.begin(command='echo application', directory=directory,
            options={'runtime': 'none', 'prepare': 'exit 17'}))
        self.assertEqual(failed['status'], 'failed', failed)
        self.assertIsNone(failed['service_id'])
        (directory / 'data/retry.txt').write_text('preserve across retries')
        success = self.launch(self.begin(command='echo application', directory=directory))
        self.assertEqual(success['status'], 'succeeded', success)
        self.assertEqual((directory / 'data/retry.txt').read_text(), 'preserve across retries')

    def test_existing_code_registration_has_no_code_update_workflow(self):
        from spearmint.peer.service_setup import ServiceSetup
        from spearmint.deployment_location import owns_code
        result = ServiceSetup(self.state, self.node, self.root / 'docker.sock').setup(self.actor, 'create',
            {'name': 'Already uploaded', 'command': 'cd /existing\necho application'})
        service = self.service(result['service']['id'])
        self.assertFalse(owns_code(service))
        self.assertNotIn('deployment', service.spec)
        self.assertEqual(service.spec['command'], 'cd /existing\necho application')
        self.assertFalse(self.manager.request(self.actor, 'history', {'service_id': service.id})['can_update'])
        with self.assertRaisesRegex(PeerError, '已有代码'):
            self.begin(service=service)

    def existing(self):
        from spearmint.peer.service_setup import ServiceSetup
        result = ServiceSetup(self.state, self.node, None).setup(self.actor, 'create',
            {'name': 'Registered app', 'command': 'echo original', 'cwd': str(self.root), 'stop_timeout': 11})
        service = self.service(result['service']['id'])
        return update_service_details(self.state, service.id, self.actor.actor,
            name=service.name, endpoint='localhost:3333', version=service.version,
            access_links=[{'label': 'API', 'url': 'https://example.org/'}],
            config_path=str(self.root / 'settings.ini'), autostart=True)

    def edit_command(self, service, command):
        return self.manager.request(self.actor, 'edit-command',
                                    {'command': command, 'service_id': service.id, 'version': service.version})

    def run_saved(self, identifier, action='start'):
        with self.state.connect(write=True) as db:
            self.controller.enqueue(db, identifier, action, uuid4().hex, 'admin', 'local', int(time.time()))
        with patch('spearmint.service_command_edit.STABLE_SECONDS', 0):
            self.controller.execute(*self.controller.claim('process'))
        with self.state.connect() as db:
            return db.execute('SELECT status,message FROM operation WHERE service_id=? ORDER BY rowid DESC',
                              (identifier,)).fetchone()

    def test_command_edit_only_while_stopped(self):
        service = self.existing()
        for status in ('running', 'starting', 'stopping', 'unknown', 'missing'):
            self.driver.states[service.target] = status
            with self.assertRaises(PeerError):
                self.edit_command(service, 'echo new')
        self.driver.states[service.target] = 'stopped'
        with self.state.connect(write=True) as db:
            self.controller.enqueue(db, service.id, 'start', uuid4().hex, 'admin', 'local', int(time.time()))
        with self.assertRaises(PeerError):
            self.edit_command(service, 'echo new')
        self.assertEqual(self.driver.actions, [])
        self.assertEqual(service, self.service(service.id))

    def test_command_edit_then_start_keeps_registration(self):
        from spearmint.native_process import signature
        from spearmint.drivers import ProcessDriver
        service = self.existing()
        command = 'cd /srv/app\nexec ./server \\\n  --port 3333'
        self.assertTrue(self.edit_command(service, command)['command_unverified'])
        saved = self.service(service.id)
        self.assertEqual(saved.spec['command'], command)
        self.assertEqual(self.driver.actions, [])
        with self.assertRaises(PeerError):
            self.edit_command(service, 'stale')
        self.assertEqual(self.run_saved(service.id)['status'], 'succeeded')
        changed = self.service(service.id)
        self.assertNotIn('command_fallback', changed.spec)
        self.assertEqual(signature(saved), signature(changed))
        self.assertEqual(ProcessDriver.description(saved), ProcessDriver.description(changed))
        self.assertEqual(changed.spec['command'], command)
        self.assertEqual(changed.target, service.target)
        for key in ('endpoint', 'config_path', 'access_links', 'autostart', 'stop_timeout', 'cwd'):
            self.assertEqual(changed.spec[key], service.spec[key])
        self.assertNotIn('deployment', changed.spec)
        self.assertEqual(list(self.manager.apps.iterdir()), [])
        self.assertEqual(self.driver.actions, [(service.target, 'start')])

    def test_command_edit_failure_restores_last_confirmed_script(self):
        service = self.existing()
        self.edit_command(service, 'echo untested')
        self.edit_command(self.service(service.id), 'exit 42')
        row = self.run_saved(service.id)
        self.assertEqual(self.service(service.id).spec, service.spec)
        self.assertEqual(self.driver.actions, [(service.target, 'start')])
        self.assertEqual(row['status'], 'failed')
        self.assertIn('已恢复原命令', row['message'])
        self.assertEqual(self.run_saved(service.id)['status'], 'succeeded')

    def test_command_edit_first_start_exits_after_launch(self):
        service = self.existing()
        self.edit_command(service, 'echo too short')
        with patch.object(self.driver, 'apply') as apply:
            row = self.run_saved(service.id, 'restart')
            apply.assert_called_once()
        self.assertEqual(row['status'], 'failed')
        self.assertEqual(self.service(service.id).spec, service.spec)

    def test_command_edit_rejects_invalid_and_managed_package(self):
        service = self.existing()
        for command in ('  ', '\x00x', '用' * 3000):
            with self.assertRaises(PeerError):
                self.edit_command(service, command)
        with self.state.connect(write=True) as db:
            db.execute('UPDATE service SET spec=? WHERE id=?',
                       (json.dumps({**service.spec, 'deployment': {'source': 'managed'}}), service.id))
        with self.assertRaises(PeerError):
            self.edit_command(service, 'echo rejected')
        self.assertEqual(self.driver.actions, [])

    def test_new_command_only_deployment_owns_code_and_has_a_default_name(self):
        from spearmint.deployment_location import owns_code
        identifier = uuid4().hex
        self.manager.request(self.actor, 'begin', {'job': identifier, 'kind': 'command', 'name': '',
            'command': 'echo bootstrap application', 'service_id': None, 'version': None, 'filename': '', 'size': 0})
        result = self.launch(identifier)
        self.assertEqual(result['status'], 'succeeded', result)
        service = self.service(result['service_id'])
        self.assertTrue(owns_code(service))
        self.assertTrue(Path(service.spec['cwd']).is_relative_to(self.manager.apps))
        self.assertTrue(service.name)

    @unittest.skipUnless(os.name == 'nt', 'Windows native supervisor integration')
    def test_real_existing_code_uses_explicit_cd_and_keeps_external_files(self):
        from spearmint.peer.service_setup import ServiceSetup
        directory = self.root / 'uploaded application'
        directory.mkdir()
        (directory / 'app.py').write_text('import time\nfrom pathlib import Path\nprint("existing-app", Path.cwd(), flush=True)\nwhile True: time.sleep(.2)\n')
        command = f'cd /d "{directory}"\n"{sys.executable}" -u app.py'
        result = ServiceSetup(self.state, self.node, self.root / 'docker.sock').setup(self.actor, 'create',
            {'name': 'Existing application', 'command': command})
        service = self.service(result['service']['id'])
        native = process_driver(self.state)
        try:
            native.apply(service, 'start', native.inspect(service))
            deadline = time.monotonic() + 5
            while 'existing-app' not in native.logs(service, 10).text and time.monotonic() < deadline:
                time.sleep(.1)
            self.assertIn('existing-app', native.logs(service, 10).text)
            self.assertIn(str(directory), native.logs(service, 10).text)
        finally:
            native.apply(service, 'stop', native.inspect(service))
        self.assertEqual(list(directory.iterdir()), [directory / 'app.py'])

    def test_python_environment_installs_offline_wheel_before_switch(self):
        wheel = BytesIO()
        with zipfile.ZipFile(wheel, 'w') as package:
            package.writestr('demo_dependency.py', 'VALUE = 42\n')
            package.writestr('demo_dependency-1.0.dist-info/METADATA', 'Metadata-Version: 2.1\nName: demo-dependency\nVersion: 1.0\n')
            package.writestr('demo_dependency-1.0.dist-info/WHEEL', 'Wheel-Version: 1.0\nGenerator: fixture\nRoot-Is-Purelib: true\nTag: py3-none-any\n')
            package.writestr('demo_dependency-1.0.dist-info/RECORD', '')
        archive = BytesIO()
        with zipfile.ZipFile(archive, 'w') as package:
            package.writestr('requirements.txt', './demo_dependency-1.0-py3-none-any.whl\n')
            package.writestr('demo_dependency-1.0-py3-none-any.whl', wheel.getvalue())
            package.writestr('app.py', 'import demo_dependency\n')
        result = self.launch(self.begin(data=archive.getvalue(), options={'prepare': 'python -c "import demo_dependency; assert demo_dependency.VALUE == 42"'}))
        self.assertEqual(result['status'], 'succeeded', result)
        service = self.service(result['service_id'])
        self.assertIn('VIRTUAL_ENV', service.spec['deployment_environment'])
        self.assertIn('Successfully installed demo-dependency', result['log'])

    @unittest.skipUnless(os.name == 'nt', 'Windows native supervisor integration')
    def test_real_windows_package_logs_update_and_failed_start_rollback(self):
        native = process_driver(self.state)
        self.controller.drivers['process'] = native
        command = '"' + sys.executable + '" -u app.py'
        def code(version):
            data = BytesIO()
            with zipfile.ZipFile(data, 'w') as archive:
                archive.writestr('app.py', f'import time, os\nprint("{version}", os.environ["SPMT_DATA_DIR"], flush=True)\nwhile True: time.sleep(.2)\n')
            return data.getvalue()
        service = None
        try:
            first = self.launch(self.begin(command=command, data=code('native-v1')))
            self.assertEqual(first['status'], 'succeeded', first)
            service = self.service(first['service_id'])
            self.assertEqual(native.inspect(service).status, 'running')
            self.assertIn('native-v1', native.logs(service, 10).text)
            links = [{'label': 'API', 'url': 'http://localhost:8080/api'}]
            before = native.inspect(service)
            service = update_service_details(self.state, service.id, self.actor.actor, name=service.name,
                endpoint=None, version=service.version, access_links=links)
            self.assertEqual(native.inspect(service), before)
            second = self.launch(self.begin(command=command, service=service, data=code('native-v2')))
            self.assertEqual(second['status'], 'succeeded', second)
            service = self.service(service.id)
            self.assertIn('native-v2', native.logs(service, 10).text)
            failed = self.launch(self.begin(command='exit 42', service=service, data=code('broken')))
            self.assertEqual(failed['status'], 'failed', failed)
            self.assertTrue(failed['rolled_back'], failed)
            service = self.service(service.id)
            self.assertEqual(native.inspect(service).status, 'running')
            self.assertIn('native-v2', native.logs(service, 10).text)
            self.assertEqual(service.spec['access_links'], links)
        finally:
            if service:
                current = self.service(service.id)
                native.apply(current, 'stop', native.inspect(current))


if __name__ == '__main__':
    unittest.main()

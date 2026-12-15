"""Clone a registered workload through two independently authorized Grove peer sessions."""
import asyncio
from dataclasses import replace
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from spearmint.catalog import register, list_services
from spearmint.clone_transfer import CloneJobs, CloneRequest
from spearmint.control import Controller
from spearmint.native_process import process_driver
from spearmint.peer.grove_service_admin import source_grant
from spearmint.peer.pairing import configured
from spearmint.peer.protocol import PeerError
from spearmint.peer.session import Session
from spearmint.service_clone import plan, platform_id, validate_clone
from spearmint.service_deployment import BULK_CHUNK, ServiceDeployments
from spearmint.state import StateError
from test_grove_voters import VoterFixture
from test_service_deployment import Driver


class CloneTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        root = Path.cwd() / 'work/tmp/service-clone/tests'
        root.mkdir(exist_ok=True, parents=True)
        temp = TemporaryDirectory(dir=root)
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        fixture = await asyncio.to_thread(VoterFixture, self.root)
        self.panel, source, target = fixture.states[:3]
        self.actor = fixture.login()
        self.nodes = {}
        self.sessions = {}
        self.calls = []
        for state in (source, target):
            node = state.identity()[0]
            driver = Driver()
            manager = ServiceDeployments(state, node, Controller(state, {'process': driver, 'docker': driver}), self.root / 'unused')
            self.nodes[node] = manager
            self.addCleanup(manager.shutdown)
            self.sessions[node] = await self.connect(manager)
        self.source, self.target = self.nodes.values()
        self.jobs = CloneJobs(self.call)
        self.addAsyncCleanup(self.jobs.shutdown)
        self.app = self.source.apps / uuid4().hex
        self.cwd = self.app / 'releases' / uuid4().hex
        self.cwd.mkdir(parents=True)
        (self.cwd / 'config.ini').write_bytes(b'initial')
        (self.cwd / 'app.py').write_text('import time, pathlib\nprint(pathlib.Path("config.ini").read_text(),flush=True)\ntime.sleep(90)')
        self.service = register(source, 'process', 'Example', '', {
            'command': f'"{sys.executable}" -u app.py', 'cwd': str(self.cwd), 'stop_timeout': 6,
            'deployment': {'source': 'managed', 'kind': 'package', 'directory': str(self.app), 'app': self.app.name},
            'config_path': str(self.cwd / 'config.ini'), 'autostart': True,
            'deployment_options': {'runtime': 'none', 'readiness': {'stable': 1}},
        }, managed=True)
        self.lose_reply = False

    async def connect(self, manager):
        panel_id = self.panel.identity()[0]
        with manager.state.connect(read_only=True) as db:
            pair = configured(db, panel_id)
        tasks, writers = [], []

        async def handler(method, params):
            self.assertIn(method, manager.methods)
            return await asyncio.to_thread(manager.dispatch, pair, params)

        def session(reader, writer):
            channel = Session(reader, writer, handler)
            tasks.append(asyncio.create_task(channel.run()))
            writers.append(writer)
            return channel

        async def close():
            server.close()
            for task in tasks:
                task.cancel()
            for writer in writers:
                writer.close()
            await asyncio.gather(*tasks, return_exceptions=True)
            await server.wait_closed()

        server = await asyncio.start_server(session, '127.0.0.1', 0)
        self.addAsyncCleanup(close)
        return session(*await asyncio.open_connection('127.0.0.1', server.sockets[0].getsockname()[1]))

    async def call(self, node, action, body, actor):
        self.calls.append((action, body.get('offset')))
        with self.panel.connect(read_only=True) as db:
            pair = configured(db, node)
        grant = source_grant(self.panel, self.panel.identity()[0], pair, actor, 'deployment')
        manager = self.nodes[node]
        if self.lose_reply == 'status' and action == 'status':
            self.lose_reply = False
            raise PeerError('BUSY', 'Inbound Peer RPC slots are full')
        reply = await self.sessions[node].call(manager.upload_method if action == 'write' else manager.method,
            {'identity': grant, 'action': action, 'body': body})
        if self.lose_reply is True and action == 'write':
            self.lose_reply = 'status'
            raise PeerError('TIMEOUT', 'Simulated lost reply after write')
        return reply

    def request(self):
        return CloneRequest(job=uuid4().hex, source=self.source.node_id, target=self.target.node_id,
            service_id=self.service.id, name=self.service.name, fingerprint=plan(self.source, self.service)['fingerprint'])

    async def transfer(self, request):
        self.assertEqual(self.jobs.start(self.actor, request), self.jobs.start(self.actor, request))
        await asyncio.wait_for(self.jobs.tasks[request.job], 40)
        return self.jobs.status(self.actor, request.job)

    async def test_current_files_settings_and_lost_first_chunk_reply(self):
        if sys.platform == 'win32':
            self.target.controller.drivers['process'] = process_driver(self.target.state)
        (self.cwd / 'config.ini').write_bytes(b'edited-after-deployment')
        (self.cwd / 'code.bin').write_bytes(os.urandom(BULK_CHUNK * 2))
        for directory in ('data', 'logs', '.venv', 'empty'):
            (self.cwd / directory).mkdir()
            if directory != 'empty':
                (self.cwd / directory / 'private').write_bytes(b'private')
        self.lose_reply = True
        request = self.request()
        try:
            result = await self.transfer(request)
            self.assertEqual(result['status'], 'succeeded', result)
            self.assertEqual(result['received'], result['size'])
            self.assertEqual([offset for action, offset in self.calls if action == 'write'], [0, BULK_CHUNK, BULK_CHUNK * 2])
            self.assertFalse(list(self.source.root.glob('*.clone')))
            self.assertFalse(list(self.target.cache.glob('*.archive')))
            new = self.target.service(result['service_id'])
            self.assertNotEqual(new.id, self.service.id)
            cwd = Path(new.spec['cwd'])
            self.assertEqual(new.spec['config_path'], 'config.ini')
            self.assertEqual(new.spec['stop_timeout'], 6)
            self.assertTrue(new.spec['autostart'])
            self.assertEqual((cwd / 'code.bin').read_bytes(), (self.cwd / 'code.bin').read_bytes())
            self.assertTrue((cwd / 'empty').is_dir())
            for directory in ('data', 'logs', '.venv'):
                self.assertFalse((cwd / directory / 'private').exists())
            self.assertEqual((cwd / 'config.ini').read_bytes(), b'edited-after-deployment')
            if sys.platform == 'win32':
                driver = self.target.controller.drivers['process']
                self.assertEqual(driver.inspect(new).status, 'running')
                self.assertIn('edited-after-deployment', driver.logs(new, 10).text)
            (cwd / 'config.ini').write_bytes(b'target-only')
            self.assertEqual((self.cwd / 'config.ini').read_bytes(), b'edited-after-deployment')
            self.assertEqual(self.source.service(self.service.id), self.service)
            self.assertEqual(self.source.controller.drivers['process'].actions, [])
            self.assertEqual((await self.transfer(self.request()))['status'], 'failed')
            self.assertEqual(len(list_services(self.target.state)), 1)
            self.assertEqual((cwd / 'config.ini').read_bytes(), b'target-only')
        finally:
            if sys.platform == 'win32':
                for item in list_services(self.target.state):
                    driver = self.target.controller.drivers['process']
                    driver.apply(item, 'stop', driver.inspect(item))

    async def test_wrong_platform_stale_plan_and_same_node_never_deploy(self):
        request = self.request()
        with self.assertRaises(PeerError):
            self.jobs.start(self.actor, request.model_copy(update={'target': request.source}))
        other = 'linux-arm64' if platform_id() != 'linux-arm64' else 'windows-amd64'
        with self.assertRaises(StateError):
            validate_clone(dict(plan(self.source, self.service)['clone'], platform=other), request.target, 'package')
        call = self.jobs.call
        async def mismatched(node, action, body, actor):
            if action == 'capabilities':
                return {'clone': 1, 'platform': other}
            return await call(node, action, body, actor)
        self.jobs.call = mismatched
        self.assertIn('架构', (await self.transfer(request))['error'])
        self.jobs.call = call
        stale = self.request().model_copy(update={'fingerprint': '0' * 64})
        self.assertIn('已变更', (await self.transfer(stale))['error'])
        self.assertNotIn(('clone-open', None), self.calls)
        self.assertFalse(list(self.target.root.glob('*.json')))

    async def test_persistent_config_only_and_failed_start(self):
        from spearmint.deployment_runtime import data_directories
        data_directories(self.cwd, self.app, ['data'])
        config = self.cwd / 'data/settings.yml'
        config.write_bytes(b'port: 3210')
        (self.cwd / 'data/database.sqlite').write_bytes(b'local')
        spec = dict(self.service.spec, command='exit 42', config_path='data/settings.yml')
        with self.source.state.connect(write=True) as db:
            db.execute('UPDATE service SET spec=? WHERE id=?', (json.dumps(spec), self.service.id))
        self.service = self.source.service(self.service.id)
        result = await self.transfer(self.request())
        self.assertEqual(result['status'], 'failed', result)
        self.assertIn('42', result['error'])
        failed = self.target.service(result['service_id'])
        self.assertFalse(failed.spec.get('autostart'))
        data = Path(failed.spec['cwd']) / 'data'
        self.assertEqual((data / 'settings.yml').read_bytes(), config.read_bytes())
        self.assertFalse((data / 'database.sqlite').exists())
        self.assertEqual(self.source.controller.drivers['process'].actions, [])

    async def test_registered_code_rebases_literal_directory_and_rejects_external_config(self):
        external = self.root / 'my app'
        external.mkdir()
        spec = {'command': f'cd "{external}"\npython app.py', 'cwd': str(self.root)}
        service = replace(self.service, spec=spec)
        details = plan(self.source, service)
        self.assertEqual(details['command'], 'python app.py')
        self.assertEqual(details['directory'], str(external.resolve()))
        command = f'cd "{external}" && .venv/bin/python app.py'
        self.assertEqual(plan(self.source, replace(service, spec={'command': command}))['command'], 'python app.py')
        for command in ('python app.py', 'cd $APP\npython app.py', f'cd "{self.source.state.directory}"\nrun'):
            with self.assertRaises(StateError):
                plan(self.source, replace(service, spec={'command': command}))
        with self.assertRaises(StateError):
            plan(self.source, replace(service, spec=dict(spec, config_path=str(self.cwd / 'config.ini'))))

    async def test_container_uses_exact_image_and_rejects_host_mounts(self):
        spec = {'command': 'docker run -p 8080:80 sample:1',
                'deployment': {'kind': 'docker', 'image_id': 'sha256:' + '1' * 64}}
        service = replace(self.service, driver='docker', spec=spec)
        self.assertEqual(plan(self.source, service)['kind'], 'docker')
        for command in ('docker run -v db:/data sample:1', 'docker run --env-file=.env sample:1'):
            with self.assertRaises(StateError):
                plan(self.source, replace(service, spec=dict(spec, command=command)))
        self.service = register(self.source.state, 'docker', 'Container', '1' * 64, spec, managed=True)
        created = []
        image = 'sha256:' + '2' * 64

        def docker(job, args):
            if args[:2] == ['image', 'inspect']:
                return json.dumps({'Id': image, 'Os': 'linux', 'Config': {}})
            if args[:2] == ['container', 'create']:
                created.append(args)
                Path(args[args.index('--cidfile') + 1]).write_text('2' * 64)
            if args[:2] == ['container', 'inspect']:
                return '/copy'
            return ''

        self.target.docker = docker
        self.assertIn('镜像', (await self.transfer(self.request()))['error'])
        self.assertEqual(created, [])
        image = spec['deployment']['image_id']
        result = await self.transfer(self.request())
        self.assertEqual(result['status'], 'succeeded', result)
        self.assertIn(image, created[0])
        self.assertNotEqual(self.target.service(result['service_id']).target, self.service.target)

    async def test_corrupt_chunk_does_not_start_target_or_leave_staging_files(self):
        call = self.jobs.call
        async def corrupt(node, action, body, actor):
            response = await call(node, action, body, actor)
            if action == 'clone-read':
                response['sha256'] = '0' * 64
            return response
        self.jobs.call = corrupt
        result = await self.transfer(self.request())
        self.assertEqual(result['status'], 'failed')
        self.assertFalse(list_services(self.target.state))
        self.assertFalse(list(self.source.root.glob('*.clone')))
        self.assertFalse(list(self.target.root.glob('*.upload')))
        self.assertEqual(self.target.load(result['id'])['status'], 'cancelled')

"""Run ordered Grove service operations using the existing service receipts."""
import asyncio
from hashlib import sha256
import json
import logging
import time
from typing import Literal

from pydantic import Field

from .catalog import get_service
from .control import ControlError, operation_data
from .grove_service_groups import Ref, clean_definition, public_job
from .peer.outbound import account_request_id
from .peer.protocol import PeerError
from .peer.service_setup import LocalAdmin
from .service_groups import SERVICE_ID, ServiceGroups
from .state import audit


LOG = logging.getLogger(__name__)
OPERATION_TIMEOUT = 120
READY_TIMEOUT = 60
POLL_INTERVAL = 1


class Run(Ref):
    action: Literal['start', 'stop']
    request_id: str = Field(pattern=SERVICE_ID)
    resume: bool = False


class Runs:
    def __init__(self, definitions, remote, controller):
        self.definitions, self.remote, self.controller = definitions, remote, controller
        self.state, self.local_id = definitions.state, definitions.local_id
        self.tasks: dict[str, asyncio.Task] = {}
        self.lock = asyncio.Lock()

    def recover(self):
        with self.state.connect(write=True) as db:
            for row in db.execute("SELECT * FROM grove_service_group_run WHERE json_extract(job,'$.status')='running'").fetchall():
                job = json.loads(row['job'])
                if job['completed'] == job['total']:
                    job.update(status='succeeded', reason=None, current_node_id=None, current_service_id=None)
                else:
                    job.update(status='paused', reason='PANEL_RESTARTED')
                self.put(db, row['realm'], row['group_id'], job)

    async def shutdown(self):
        tasks = tuple(self.tasks.values())
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    async def edit(self, actor, reference, editing):
        self.require_idle(reference.id)
        definition = None
        if editing:
            definition = clean_definition(reference)
            _, previous = await self.remote.work(self.definitions.current, actor, reference.id)
            known = {(row['node_id'], row['service_id'], row['status_only']): row['name']
                     for row in previous['members']} if previous else {}
            catalogs = {}
            for member in definition['members']:
                node, service = member['node_id'], member['service_id']
                key = (node, service, member['status_only'])
                if key in known:
                    member['name'] = known[key]
                    continue
                if node not in catalogs:
                    catalogs[node] = await self.catalog(actor, node)
                entry = catalogs[node].get(service)
                if entry is None:
                    raise PeerError('NOT_FOUND', '所选服务已取消登记或目标目录暂不可用。')
                if not member['status_only'] and not {'start', 'stop'} <= set(entry['actions']):
                    raise PeerError('DENIED', '该服务当前仅能作为状态成员。')
                member['name'] = entry['name']
        async with self.lock:
            self.require_idle(reference.id)
            return await self.remote.work(self.definitions.save, actor, reference, definition)

    def require_idle(self, group_id):
        task = self.tasks.get(group_id)
        if task and not task.done():
            raise PeerError('BUSY', '此面板正在执行该服务组的任务。')

    @staticmethod
    def put(db, realm, group, job):
        db.execute('''INSERT INTO grove_service_group_run VALUES (?,?,?) ON CONFLICT(realm,group_id)
                   DO UPDATE SET job=excluded.job''', (realm, group, json.dumps(job)))

    def prepare(self, actor, intent):
        with self.state.connect(write=True) as db:
            LocalAdmin(actor).require(db)
            from .grove_voters import require_no_transition
            require_no_transition(db)
            realm = self.definitions.realm(db)
            group = self.definitions.view(self.definitions.record(db, realm, intent.id))
            if not group or group['version'] != intent.version:
                raise PeerError('CONFLICT', '服务组已变化，请刷新后重试。')
            self.definitions.check_shared(db, realm, intent.id, group)
            row = db.execute('SELECT job FROM grove_service_group_run WHERE realm=? AND group_id=?', (realm, intent.id)).fetchone()
            old = json.loads(row['job']) if row else None
            same = old and old['request_id'] == intent.request_id
            if same and (old['account'], old['version'], old['action']) != (actor.account_id, intent.version, intent.action):
                raise PeerError('CONFLICT', '该请求属于另一账号或操作。')
            if intent.resume:
                if not same or old['status'] not in {'paused', 'failed'}:
                    raise PeerError('CONFLICT', '未找到可以继续的任务。')
                job = old
                step = job['steps'][job['completed']]
                if step.pop('retry', False):
                    step['attempt'] += 1
                    step.pop('receipt', None)
                    step.pop('submitted', None)
                    step.pop('version', None)
                job.update(status='running', reason=None)
            elif same:
                return realm, old, False
            else:
                if old and old['version'] == intent.version and old['completed'] < old['total']:
                    pending = old['steps'][old['completed']]
                    if pending.get('submitted') and pending.get('receipt', {}).get('status') not in {'succeeded', 'failed', 'uncertain'}:
                        raise PeerError('CONFLICT', '上次操作回执待确认，请先继续原任务。')
                members = [member for member in group['members'] if not member['status_only']]
                if not members:
                    raise PeerError('CONFLICT', '此组只有状态成员。')
                if intent.action == 'stop':
                    members.reverse()
                job = {'account': actor.account_id, 'request_id': intent.request_id, 'version': intent.version,
                       'action': intent.action, 'status': 'running', 'completed': 0, 'total': len(members),
                       'steps': [{**member, 'attempt': 0} for member in members], 'reason': None}
                job.update(current_node_id=members[0]['node_id'], current_service_id=members[0]['service_id'])
            self.save_progress(db, realm, intent.id, job)
            audit(db, actor.operation_actor, actor.address,
                  'service.group.resumed' if intent.resume else 'service.group.submitted', intent.id)
        return realm, job, True

    async def start(self, actor, intent):
        async with self.lock:
            self.require_idle(intent.id)
            realm, job, execute = await self.remote.work(self.prepare, actor, intent)
            if execute:
                task = self.tasks[intent.id] = asyncio.create_task(self.run(actor, realm, intent.id, job))
                task.add_done_callback(lambda finished: self.finished(intent.id, finished))
            return public_job(job, actor.account_id)

    def finished(self, group_id, task):
        if self.tasks.get(group_id) is task:
            del self.tasks[group_id]
        if not task.cancelled() and (error := task.exception()):
            LOG.error('Could not save Grove service group progress', exc_info=error)

    def save_progress(self, db, realm, group, job):
        job['progress_revision'] = job.get('progress_revision', 0) + 1
        job['receipts'] = [{key: step[key] for key in ('node_id', 'service_id', 'receipt')}
                           for step in job['steps'] if 'receipt' in step]
        self.put(db, realm, group, job)

    def progress(self, realm, group, job):
        with self.state.connect(write=True) as db:
            self.save_progress(db, realm, group, job)

    def local_catalog(self, actor):
        with self.state.connect(read_only=True) as db:
            LocalAdmin(actor).require(db)
            services = ServiceGroups.services(db)
        return {item.id: {'name': item.name, 'version': item.version, 'actions': item.actions} for item in services}

    async def catalog(self, actor, node):
        if node == self.local_id:
            return await self.remote.work(self.local_catalog, actor)
        result = await self.remote.grove_service(node, actor, 'catalog', {})
        if result is None or 'services' not in result:
            raise PeerError('OFFLINE', '目标节点的服务目录暂不可用。')
        return {service['id']: service for service in result['services']}

    def local_receipt(self, actor, service, key):
        with self.state.connect(read_only=True) as db:
            LocalAdmin(actor).require(db)
            row = db.execute('SELECT * FROM operation WHERE service_id=? AND request_key=? AND actor=?',
                             (service, key, actor.operation_actor)).fetchone()
            return operation_data(row, db=db) if row else None

    async def receipt(self, actor, step, key):
        if step['node_id'] == self.local_id:
            return await self.remote.work(self.local_receipt, actor, step['service_id'], key)
        result = await self.remote.grove_service(step['node_id'], actor, 'receipt',
            {'service_id': step['service_id'], 'request_id': account_request_id(actor, key)})
        receipt = result.get('receipt') if result else None
        return receipt.get('operation') if receipt else None

    async def submit(self, actor, step, action, key):
        version = step['version']
        if step['node_id'] == self.local_id:
            return await self.remote.work(self.submit_local, actor, step['service_id'], action, key, version)
        result = await self.remote.account_action(step['node_id'], step['service_id'],
            {'action': action, 'service_version': version}, key, actor)
        return result.get('operation')

    def submit_local(self, actor, service_id, action, key, version):
        return self.controller.submit(actor, service_id, action, key, service_version=version)

    def local_status(self, actor, service_id):
        with self.state.connect(read_only=True) as db:
            LocalAdmin(actor).require(db)
            service = get_service(db, service_id)
        if service is None:
            raise PeerError('NOT_FOUND', '服务已取消登记。')
        return self.controller.describe(service)['observation']

    async def observed(self, actor, step):
        if step['node_id'] == self.local_id:
            return await self.remote.work(self.local_status, actor, step['service_id'])
        return await self.remote.grove_service(step['node_id'], actor, 'status', {'service_id': step['service_id']})

    async def ready(self, actor, step, action):
        stable = None
        wanted = {'running'} if action == 'start' else {'stopped', 'failed'}
        async with asyncio.timeout(READY_TIMEOUT):
            while True:
                sample = await self.observed(actor, step) or {}
                if not sample.get('stale', True) and sample.get('status') in wanted and (
                        action == 'stop' or sample.get('health') not in {'starting', 'unhealthy'}):
                    stable = stable or time.monotonic()
                    if time.monotonic() - stable >= POLL_INTERVAL:
                        return
                else:
                    stable = None
                    if (not sample.get('stale', True) and sample.get('status') in {'missing', 'stopped', 'failed'}
                            and action == 'start'):
                        step['retry'] = True
                        raise PeerError('SERVICE_NOT_READY', '成员未能进入就绪状态。')
                await asyncio.sleep(POLL_INTERVAL)

    async def run_step(self, actor, realm, group_id, job, step):
        service, node = step['service_id'], step['node_id']
        action = job['action']
        key = sha256(f"{group_id}:{job['request_id']}:{node}:{service}:{step['attempt']}".encode()).hexdigest()[:32]
        result = await self.receipt(actor, step, key)
        if result is None and 'receipt' not in step:
            if 'version' not in step:
                entry = (await self.catalog(actor, node)).get(service)
                if entry is None:
                    raise PeerError('NOT_FOUND', '所选服务已取消登记。')
                if action not in entry['actions']:
                    raise PeerError('DENIED', '目标节点未授予此服务的启停权限。')
                step['version'] = entry['version']
            step['submitted'] = True
            await self.remote.work(self.progress, realm, group_id, job, wait=True)
            result = await self.submit(actor, step, action, key)
        async with asyncio.timeout(OPERATION_TIMEOUT):
            while result is None or result['status'] in {'queued', 'running'}:
                await asyncio.sleep(POLL_INTERVAL)
                result = await self.receipt(actor, step, key)
        if result['status'] not in {'succeeded', 'failed', 'uncertain'}:
            raise PeerError('PROTOCOL', '目标返回了无效的服务回执。')
        step['receipt'] = {name: result[name] for name in ('id', 'status', 'reason') if name in result}
        await self.remote.work(self.progress, realm, group_id, job, wait=True)
        if result['status'] == 'failed':
            step['retry'] = True
            raise PeerError(result.get('reason') or 'OPERATION_FAILED', '成员操作失败。')
        if result['status'] == 'uncertain' or action == 'start':
            try:
                await self.ready(actor, step, action)
            except TimeoutError as error:
                raise PeerError('SERVICE_NOT_READY', '等待成员就绪超时。') from error

    async def run(self, actor, realm, group_id, job):
        try:
            for step in job['steps'][job['completed']:]:
                current_realm, group = await self.remote.work(self.definitions.current, actor, group_id, wait=True)
                if current_realm != realm or group is None or group['version'] != job['version']:
                    raise PeerError('CONFLICT', '服务组定义已变化。')
                job.update(current_node_id=step['node_id'], current_service_id=step['service_id'])
                await self.remote.work(self.progress, realm, group_id, job, wait=True)
                await self.run_step(actor, realm, group_id, job, step)
                job['completed'] += 1
                if job['completed'] == job['total']:
                    job.update(status='succeeded', current_node_id=None, current_service_id=None, reason=None)
                await self.remote.work(self.progress, realm, group_id, job, wait=True)
        except (PeerError, ControlError) as error:
            job.update(status='paused', reason=error.code or 'OPERATION_FAILED')
        except TimeoutError:
            job.update(status='paused', reason='OPERATION_UNCONFIRMED')
        except asyncio.CancelledError:
            job.update(status='paused', reason='PANEL_RESTARTED')
            raise
        except Exception:
            LOG.exception('Grove service group operation interrupted')
            job.update(status='paused', reason='OPERATION_UNCONFIRMED')
        finally:
            await self.remote.work(self.progress, realm, group_id, job, wait=True)

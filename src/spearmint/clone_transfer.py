"""Drive a clone from the signed-in panel, holding at most one Mesh chunk at a time."""
import asyncio
from contextlib import suppress
from hashlib import sha256
import logging
import re
import time

from pydantic import BaseModel, ConfigDict, Field

from .catalog import service_name
from .peer.protocol import PeerError, parse_b64
from .service_artifacts import MAX_UPLOAD
from .service_clone import fingerprint
from .service_deployment import BULK_CHUNK, FINAL
from .state import StateError


class CloneRequest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    job: str = Field(pattern=r'^[a-f0-9]{32}$')
    source: str = Field(pattern=r'^spm1-[a-f0-9]{64}$')
    target: str = Field(pattern=r'^spm1-[a-f0-9]{64}$')
    service_id: str = Field(pattern=r'^[a-f0-9]{32}$')
    fingerprint: str = Field(pattern=r'^[a-f0-9]{64}$')
    name: str = Field(min_length=1, max_length=80)


TRANSIENT = {'BUSY', 'OFFLINE', 'NO_ROUTE', 'ROUTE_LOST', 'TIMEOUT', 'UNAVAILABLE', 'DISCONNECTED'}


class CloneJobs:
    def __init__(self, call):
        self.call = call
        self.tasks = {}
        self.receipts = {}

    def start(self, actor, request):
        if request.source == request.target:
            raise PeerError('INVALID_REQUEST', '请选择其他节点。')
        try:
            service_name(request.name)
        except StateError as error:
            raise PeerError('INVALID_REQUEST', '请输入有效的服务名称。') from error
        key = request.job
        if key in self.receipts:
            previous, owner, result = self.receipts[key]
            if request != previous or owner != actor.account_id:
                raise PeerError('CONFLICT', '请重新发起克隆。')
            return result.copy()
        if len(self.tasks) >= 2:
            raise PeerError('BUSY', '当前面板已有两个克隆任务，请稍后再试。')
        for previous, _, _ in (self.receipts[other] for other in self.tasks):
            if (previous.target, previous.name.strip()) == (request.target, request.name.strip()):
                raise PeerError('BUSY', '目标节点的同名服务正在克隆。')
        for old in list(self.receipts):
            if len(self.receipts) < 100:
                break
            if old not in self.tasks:
                del self.receipts[old]
        receipt = {'id': key, 'source': request.source, 'target': request.target, 'name': request.name,
                   'status': 'running', 'phase': '核对源服务和目标节点', 'size': 0, 'received': 0}
        self.receipts[key] = (request, actor.account_id, receipt)
        task = asyncio.create_task(self.run(actor, request, receipt))
        self.tasks[key] = task
        task.add_done_callback(lambda _: self.tasks.pop(key, None))
        return receipt.copy()

    def status(self, actor, key):
        entry = self.receipts.get(key)
        if not entry or actor.account_id != entry[1]:
            raise PeerError('NOT_FOUND', '当前面板没有这笔克隆回执，请在目标节点核对部署记录。')
        return entry[2].copy()

    async def shutdown(self):
        active = list(self.tasks.values())
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)

    async def run(self, actor, request, progress):
        source, target = request.source, request.target
        job = {'job': request.job}
        opened = uploading = False

        async def rpc(node, action, body, *, reconcile=None):
            deadline, delay = time.monotonic() + 120, .5
            while True:
                try:
                    if reconcile is not None and progress.get('waiting'):
                        status = await self.call(target, 'status', job, actor)
                        if reconcile in status.get('received', []):
                            progress.pop('waiting', None)
                            return status
                    reply = await self.call(node, action, body, actor)
                    progress.pop('waiting', None)
                    return reply
                except PeerError as error:
                    if error.code not in TRANSIENT:
                        raise
                    if time.monotonic() >= deadline:
                        raise PeerError('TIMEOUT', '节点长时间未响应，请核对目标节点的部署记录。') from error
                    progress['waiting'] = True
                    await asyncio.sleep(delay)
                    delay = min(5, delay * 2)

        async def release():
            with suppress(Exception):
                await self.call(source, 'clone-close', job, actor)

        try:
            caps = await rpc(target, 'capabilities', {})
            if caps.get('clone') != 1:
                raise PeerError('DEPLOY_FAILED', '目标节点需要更新 Spearmint 才能接收克隆。')
            details = await rpc(source, 'clone-plan', {'service_id': request.service_id})
            clone = details['clone']
            if (clone['node'] != source or clone['service'] != request.service_id
                    or fingerprint(details) != request.fingerprint):
                raise PeerError('CONFLICT', '源服务已变更，请重新核对后克隆。')
            if not caps.get('platform') or caps['platform'] != clone['platform']:
                raise PeerError('DEPLOY_FAILED', '目标节点与源节点的操作系统或 CPU 架构不同。')
            config = {**job, 'name': request.name, 'version': None, 'service_id': None, 'clone': clone,
                      'kind': details['kind'], 'options': details['options'], 'command': details['command'],
                      'filename': '', 'size': 0}
            if details['kind'] == 'package':
                progress['phase'] = '在源节点打包代码和配置'
                opened = True
                export = await rpc(source, 'clone-open', {**job, 'service_id': request.service_id,
                                                          'fingerprint': request.fingerprint})
                while export['status'] == 'packing':
                    await asyncio.sleep(.5)
                    export = await rpc(source, 'clone-status', job)
                if export['status'] != 'ready':
                    raise PeerError('DEPLOY_FAILED', export.get('error') or '源节点打包失败。')
                if (type(export['size']) is not int or not 0 < export['size'] <= MAX_UPLOAD
                        or not re.fullmatch('[0-9a-f]{64}', export['sha256'])):
                    raise PeerError('PROTOCOL', '源节点的服务包摘要无效。')
                config.update(size=export['size'], sha256=export['sha256'], filename='clone.zip')
                progress['size'] = export['size']
            progress['phase'] = '准备目标目录'
            state = await rpc(target, 'begin', config)
            uploading = state['status'] in {'uploading', 'ready'}
            if uploading and config['size']:
                progress.update(phase='传输代码和配置', received=state.get('received_bytes', 0))
                received = set(state.get('received', []))
                for index, offset in enumerate(range(0, config['size'], BULK_CHUNK)):
                    if index in received:
                        continue
                    part = await rpc(source, 'clone-read', {**job, 'offset': offset})
                    raw = parse_b64(part['data'], BULK_CHUNK)
                    if len(raw) != min(BULK_CHUNK, config['size'] - offset) or sha256(raw).hexdigest() != part['sha256']:
                        raise PeerError('PROTOCOL', '源节点返回的分块不完整。')
                    reply = await rpc(target, 'write', {**job, 'offset': offset, 'data': part['data'],
                                                        'sha256': part['sha256']}, reconcile=index)
                    progress['received'] = reply['received_bytes']
            if opened:
                await release()
                opened = False
            if uploading:
                progress['phase'] = '在目标节点部署并启动'
                state = await rpc(target, 'launch', job)
                uploading = False
            while state['status'] not in FINAL:
                progress['phase'] = state['phase']
                await asyncio.sleep(1)
                state = await rpc(target, 'status', job)
            if state['status'] == 'succeeded' and (state.get('readiness_result') or {}).get('status') == 'ready':
                progress.update(status='succeeded', phase='克隆完成，服务已就绪', service_id=state['service_id'])
            else:
                progress.update(status='failed', phase=state['phase'], service_id=state.get('service_id'),
                                error=state.get('error') or '未确认目标服务就绪。')
        except PeerError as error:
            progress.update(status='failed', error=str(error)[:1500])
        except Exception:
            logging.getLogger(__name__).exception('Service clone %s failed', request.job)
            progress.update(status='failed', error='克隆回执异常，请核对目标节点部署记录。')
        finally:
            progress.pop('waiting', None)
            if opened:
                await release()
            if uploading:
                with suppress(Exception):
                    await self.call(target, 'cancel', job, actor)

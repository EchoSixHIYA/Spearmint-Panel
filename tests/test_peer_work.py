"""Admission under simultaneous Grove refreshes and operator requests."""
import asyncio
from concurrent.futures import ThreadPoolExecutor
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from spearmint.peer import services
from spearmint.peer.protocol import PeerError


class PeerWorkTest(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.panel = SimpleNamespace(
            local_work=services.LocalWork(services.LOCAL_WORKERS, 'state-test'),
            identity_work=services.LocalWork(services.IDENTITY_WORKERS, 'identity-test'),
            rpc_pool=ThreadPoolExecutor(1), rpc_slots=asyncio.Semaphore(1))
        for pool in (self.panel.local_work.pool, self.panel.identity_work.pool, self.panel.rpc_pool):
            self.addCleanup(pool.shutdown)

    def submit(self, action, *args, **kwargs):
        return asyncio.create_task(services.PeerServices.work(self.panel, action, *args, **kwargs))

    async def occupy(self, lane):
        while not lane.slots.locked():
            await lane.slots.acquire()

    async def test_full_state_pool_does_not_block_identity_or_drop_burst(self):
        # IsolatedAsyncioTestCase traces every scheduled callback in debug mode.
        # Run this burst with the server's loop settings and the real queue deadline.
        loop = asyncio.get_running_loop()
        self.addCleanup(loop.set_debug, loop.get_debug())
        loop.set_debug(False)
        lane = self.panel.local_work
        await self.occupy(lane)
        expected = list(range(services.LOCAL_QUEUE_LIMIT))
        seen = []
        pending = [self.submit(seen.append, i) for i in expected]
        await asyncio.sleep(0)
        self.assertEqual(lane.waiting, len(expected))
        with self.assertRaises(PeerError) as full:
            await self.submit(seen.append, 'overflow')
        self.assertEqual(full.exception.code, 'BUSY')

        def grant(i):
            return i, threading.current_thread().name

        with patch.object(services, 'source_grant', grant):
            replies = await asyncio.gather(*(self.submit(grant, i) for i in range(16)))
        self.assertEqual([i for i, _ in replies], list(range(16)))
        self.assertTrue(all(name.startswith('identity-test') for _, name in replies))
        self.assertFalse(seen)
        for _ in range(services.LOCAL_WORKERS):
            lane.slots.release()
        await asyncio.gather(*pending)
        self.assertEqual(sorted(seen), expected)
        self.assertEqual(lane.waiting, 0)

    async def test_identity_wait_does_not_block_local_work_or_skip_validation(self):
        lane = self.panel.identity_work
        await self.occupy(lane)
        valid = True

        def validate():
            if not valid:
                raise PeerError('DENIED', 'Session revoked while queued')

        with patch.object(services, 'source_identity', validate):
            pending = self.submit(validate)
            await asyncio.sleep(0)
            self.assertEqual(lane.waiting, 1)
            self.assertEqual(await self.submit(lambda: 42), 42)
            valid = False
            lane.slots.release()
            with self.assertRaises(PeerError) as denied:
                await pending
            self.assertEqual(denied.exception.code, 'DENIED')

    async def test_cancel_and_timeout_do_not_submit_or_leak(self):
        lane = self.panel.local_work
        await self.occupy(lane)
        seen = []
        cancelled = self.submit(seen.append, 'cancelled')
        await asyncio.sleep(0)
        cancelled.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await cancelled
        with patch.object(services, 'LOCAL_QUEUE_SECONDS', .02):
            with self.assertRaises(PeerError) as timeout:
                await self.submit(seen.append, 'expired')
        self.assertEqual(timeout.exception.code, 'BUSY')
        self.assertEqual(lane.waiting, 0)
        lane.slots.release()
        await self.submit(seen.append, 'ok')
        self.assertEqual(seen, ['ok'])

    async def test_cancel_during_execution_keeps_slot_until_thread_returns(self):
        lane = self.panel.local_work
        await self.occupy(lane)
        lane.slots.release()
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        finish = threading.Event()

        def block():
            loop.call_soon_threadsafe(started.set)
            finish.wait(5)

        try:
            task = self.submit(block)
            await asyncio.wait_for(started.wait(), 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            next_task = self.submit(lambda: 2)
            await asyncio.sleep(0)
            self.assertEqual(lane.waiting, 1)
        finally:
            finish.set()
        self.assertEqual(await next_task, 2)

    async def test_inbound_rpc_keeps_separate_fail_fast_limit(self):
        await self.panel.rpc_slots.acquire()
        with self.assertRaises(PeerError) as full:
            await self.submit(lambda: None, rpc=True)
        self.assertEqual(full.exception.code, 'BUSY')
        self.assertEqual(str(full.exception), 'Inbound Peer RPC slots are full')
        self.assertEqual(await self.submit(lambda: 1), 1)

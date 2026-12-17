import asyncio
from pathlib import Path
from types import SimpleNamespace
import unittest

from spearmint.config import Config
from spearmint.peer.neighbors import LIMIT, Neighbors


class MeshCapacityTest(unittest.TestCase):
    def scheduler(self):
        def pair(node, fixed=False):
            return SimpleNamespace(node_id=node, legacy=False, fixed_source_ip='fixed' if fixed else None)
        def link(pair):
            return SimpleNamespace(pair=pair, session=SimpleNamespace(closed=False, pending=0, handling=0, write_bytes=0))
        pairs = {name: pair(name, name == 'fixed') for name in ('fixed', 'busy', 'spare', 'web', 'server')}
        manager = SimpleNamespace(neighbors={n: link(pairs[n]) for n in ('busy', 'spare')},
                                  admitted=pairs, pairs=pairs, endpoints={'web': ('known',)})
        self.now = 10
        scheduler = Neighbors(manager, target=2, minimum=1, clock=lambda: self.now)
        return scheduler, manager, pairs, link

    def test_offline_fixed_peer_cannot_starve_normal_trials(self):
        scheduler, manager, pairs, link = self.scheduler()
        self.assertTrue(scheduler.allow_dial(pairs['web']))
        self.assertTrue(scheduler.allow_dial(pairs['fixed']))
        scheduler.failed('web')
        self.assertFalse(scheduler.allow_dial(pairs['web']))
        manager.neighbors.update({str(i): link(pairs['busy']) for i in range(LIMIT - 3)})
        self.assertFalse(scheduler.can_trial())
        self.assertEqual(scheduler.reason, 'fixed_priority')

    def test_rehearsal_preserves_traffic_expires_and_respects_capacity(self):
        s, manager, pairs, link = self.scheduler()
        for item in manager.neighbors.values():
            item.session.pending = 1
        self.assertFalse(s.can_trial())
        s.reserve_split({'web', 'server', 'unknown'}, {'web'}, cutover=False)
        self.assertNotIn('unknown', s.split_peers)
        self.assertTrue(s.allow_dial(pairs['web']))
        self.assertTrue(s.accept(pairs['web']))
        manager.neighbors['web'] = link(pairs['web'])
        self.assertTrue(s.accept(pairs['server'], inbound=True))
        self.assertEqual(s.steady_target(), 3)
        self.assertEqual(s.victims(), [])
        s.reserve_split({'web', 'server'}, {'web'}, cutover=True)
        s.reserve_split(set(), set(), cutover=False)
        self.now += 90
        self.assertIn('split_rehearsal', s.protections()['web'])
        self.now += 240
        self.assertEqual(s.steady_target(), 2)
        self.assertEqual(s.victims(), [manager.neighbors['web']])
        manager.neighbors.update({str(i): link(pairs['busy']) for i in range(LIMIT - 3)})
        s.reserve_split({'server'}, {'server'}, cutover=False)
        self.assertFalse(s.allow_dial(pairs['server']))
        self.assertFalse(s.accept(pairs['server'], inbound=True))

    def test_reservation_wakes_backoff_once_and_obeys_later_failures(self):
        s, _, pairs, _ = self.scheduler()
        async def run():
            s.failed('web')
            wait = asyncio.create_task(s.wait_retry('web', 30))
            await asyncio.sleep(0)
            s.reserve_split({'web'}, {'web'}, cutover=False)
            await asyncio.wait_for(wait, 1)
            self.assertTrue(s.allow_dial(pairs['web']))
            s.failed('web')
            s.reserve_split({'web'}, {'web'}, cutover=False)
            self.assertFalse(s.allow_dial(pairs['web']))
        asyncio.run(run())
        self.assertFalse(s.retry_waiters)

    def test_only_current_outgoing_rehearsal_dials_get_short_backoff(self):
        s, _, _, _ = self.scheduler()
        s.reserve_split({'web', 'server'}, {'web'}, cutover=False)
        for _ in range(8):
            s.failed('web')
            s.failed('server')
        self.assertEqual(s.until['web'], self.now + 4)
        self.assertEqual(s.until['server'], self.now + 30)
        self.now += 76
        s.failed('web')
        self.assertEqual(s.until['web'], self.now + 30)

    def test_ninth_fixed_member_does_not_hit_the_previous_eight_link_ceiling(self):
        manager = SimpleNamespace(neighbors={str(index): object() for index in range(8)})
        scheduler = Neighbors(manager)
        fixed = SimpleNamespace(legacy=False, fixed_source_ip='192.168.20.10')
        self.assertEqual(LIMIT, 128)
        self.assertTrue(scheduler.allow_dial(fixed))
        self.assertTrue(scheduler.accept(fixed))

    def test_full_fixed_target_allows_bounded_authenticated_recovery(self):
        fixed = SimpleNamespace(legacy=False, fixed_source_ip='192.168.20.10')
        manager = SimpleNamespace(neighbors={
            str(index): SimpleNamespace(pair=fixed, address=f'192.168.21.{index + 1}') for index in range(7)
        }, admitted={})
        scheduler = Neighbors(manager)
        release = scheduler.incoming('192.168.20.12')
        self.assertIsNotNone(release)
        self.assertIsNone(scheduler.incoming('192.168.20.13'))
        release()
        self.assertEqual(scheduler.steady_target(), 9)
        for index in range(7, 11):
            pair = SimpleNamespace(node_id=str(index), legacy=False, fixed_source_ip=None)
            self.assertTrue(scheduler.accept(pair, inbound=True))
            manager.neighbors[pair.node_id] = SimpleNamespace(pair=pair)
        self.assertFalse(scheduler.accept(SimpleNamespace(node_id='excess', legacy=False, fixed_source_ip=None), inbound=True))

    def test_neighbor_configuration_supports_the_physical_capacity(self):
        config = Config(Path('state'), 'https://localhost:18443', Path('web'), Path('docker'), neighbor_target=64)
        self.assertEqual(config.neighbor_target, 64)
        with self.assertRaises(ValueError):
            Config(Path('state'), 'https://localhost:18443', Path('web'), Path('docker'), neighbor_target=128)


if __name__ == '__main__':
    unittest.main()

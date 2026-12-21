"""Dial evidence is display-only and scoped to the authenticated adjacency."""
from pathlib import Path
from ipaddress import ip_network
from types import SimpleNamespace
import unittest
from unittest.mock import AsyncMock, Mock, patch

from spearmint.peer.manager import Neighbor, PeerManager
from spearmint.peer.observations import DIAL_CAPABILITY, METHOD, Observations, TTL
from spearmint.peer.protocol import PeerError, encode


def manager(node):
    return PeerManager(SimpleNamespace(directory=Path('.')), node)


def link(owner, remote, *, outgoing, modern=True):
    pair = SimpleNamespace(node_id=remote, enabled=True, legacy=False, public_data=lambda: {})
    session = SimpleNamespace(closed=False, writer=Mock(), last_pong=10, link_metrics=lambda: {})
    initiator = owner.local_id if outgoing else remote
    rank = (initiator != min(owner.local_id, remote), 'first')
    capabilities = frozenset((METHOD, DIAL_CAPABILITY) if modern else (METHOD,))
    neighbor = Neighbor(pair, session, 'first', rank, initiator, 1., '127.0.0.1', capabilities)
    owner.pairs[remote] = pair
    owner.neighbors[remote] = neighbor
    return neighbor


class MeshDirection(unittest.IsolatedAsyncioTestCase):
    async def test_adapter_refresh_reclassifies_an_early_session_without_reconnect(self):
        owner = manager('a')
        current = link(owner, 'b', outgoing=True)
        current.address, current.local_ip = '192.168.11.12', '192.168.11.10'
        interfaces = {current.local_ip: ip_network('192.168.11.0/24')}
        with patch.object(owner.lan, 'refresh', return_value=(interfaces, {})):
            await owner.refresh_lan(None, {}, {}, None, set())
        self.assertIs(owner.neighbors['b'], current)
        self.assertTrue(owner.status_for(current.pair)['lan_direct'])

    def test_hello_stays_within_existing_protocol_limit(self):
        owner = manager('spm1-' + 'a' * 64)
        owner.control_handler = Mock()
        owner.adaptive = owner.relay_enabled = True
        capabilities = owner.hello_capabilities(SimpleNamespace(legacy=False))
        self.assertIn(DIAL_CAPABILITY, capabilities)
        encode(dict(type='hello', protocol_version=1, mesh_id='a' * 32,
                    node_id=owner.local_id, session_id='b' * 32, capabilities=capabilities))

    async def test_duplicate_dials_in_either_order_leave_one_session_and_two_directions(self):
        for outbound_first in (True, False):
            owner = manager('a')
            current = link(owner, 'b', outgoing=outbound_first)
            pair = current.pair
            owner.authenticate = AsyncMock(return_value=(pair, 'second', current.address, current.capabilities, None))
            seen = []

            async def inspect():
                seen.append(owner.status_for(pair))

            with patch('spearmint.peer.manager.Session') as session:
                session.return_value.closed = False
                session.return_value.run = inspect
                session.return_value.link_metrics.return_value = {}
                await owner.use_connection(None, None, None if outbound_first else pair, Mock())
                if outbound_first:
                    session.assert_not_called()
                    seen.append(owner.status_for(pair))
                    owner.close_neighbor(current, 'test')
                else:
                    current.session.writer.transport.abort.assert_called_once()
            self.assertEqual(len(seen), 1)
            self.assertEqual(seen[0]['dial_direction'], 'both')
            self.assertEqual(seen[0]['initiator_node_id'], 'a')
            self.assertNotIn('dial_direction', owner.status_for(pair))
            self.assertEqual(link(owner, 'b', outgoing=False).dial_direction, 'inbound')

    def test_report_is_relative_to_neighbor_expires_and_supports_old_panels(self):
        now = 10
        reporter, observer = manager('b'), manager('a')
        reader = link(reporter, 'a', outgoing=False)
        link(reporter, 'c', outgoing=False)
        source = link(observer, 'b', outgoing=True)
        observer.pairs['c'] = reporter.pairs['c']
        reports = Observations(reporter, clock=lambda: now)
        received = Observations(observer, clock=lambda: now)
        page = reports.response(reader, {})
        received.accept(source, page)
        self.assertEqual(received.status('c')[0]['dial_direction'], 'inbound')
        legacy = link(reporter, 'a', outgoing=False, modern=False)
        old_page = reports.response(legacy, {})
        self.assertTrue(all('dial_direction' not in row for row in old_page['records']))
        received.accept(source, old_page)
        self.assertNotIn('dial_direction', received.status('c')[0])
        received.accept(source, page)
        now += TTL
        self.assertEqual(received.status('c'), [])
        page['records'][-1]['dial_direction'] = 'invalid'
        with self.assertRaises(PeerError):
            received.accept(source, page)

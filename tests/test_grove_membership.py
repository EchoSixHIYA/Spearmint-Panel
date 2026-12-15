"""Membership projections for independent directories, without live Grove changes."""
import unittest

from spearmint import grove_membership as membership
from spearmint.peer.protocol import PeerError


class MembershipTest(unittest.TestCase):
    first = {'id': 'grv1-' + 'a' * 32, 'public_key': b'a' * 32}
    second = {'id': 'grv1-' + 'b' * 32, 'public_key': b'b' * 32}
    account = {'id': 'usr1-' + '1' * 32, 'name': 'admin', 'enabled': True, 'role': 'node_admin', 'epoch': 1}

    def test_legacy_identity_is_stable_but_same_name_does_not_merge_accounts(self):
        user = membership.project(self.first, self.account, None, False)
        renamed = {**self.account, 'name': 'renamed', 'epoch': 2}
        self.assertEqual(user.person_id, membership.project(self.first, renamed, None, False).person_id)
        other = membership.project(self.second, self.account, None, False)
        self.assertNotEqual(user.person_id, other.person_id)
        self.assertNotEqual(user.person_id, membership.origin_person(self.first['public_key'], user.member_id, 'f' * 32))

    def test_same_person_has_independent_role_and_revocation_in_each_directory(self):
        owner = membership.project(self.first, self.account, None, False)
        local = {**self.account, 'id': 'usr1-' + '2' * 32, 'person_id': owner.person_id, 'role': 'remote_operator'}
        operator = membership.project(self.second, local, None, False)
        self.assertEqual(owner.person_id, operator.person_id)
        self.assertNotEqual(owner.member_id, operator.member_id)
        self.assertEqual(operator.require(self.second['id']).role, 'remote_operator')
        with self.assertRaises(PeerError):
            operator.require(self.second['id'], admin=True)
        with self.assertRaises(PeerError):
            owner.require(self.second['id'], admin=True)
        with self.assertRaises(PeerError):
            membership.project(self.second, local, None, True).require(self.second['id'])
        self.assertEqual(owner.require(self.first['id'], admin=True).role, 'node_admin')

    def test_invalid_binding_never_silently_becomes_a_new_identity(self):
        for value in ('', None, self.account['id']):
            with self.assertRaises(PeerError):
                membership.project(self.first, {**self.account, 'person_id': value}, None, False)

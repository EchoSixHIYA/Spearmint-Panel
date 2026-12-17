"""Bind a transient browser connection to a node, without issuing a Grove grant."""
import re
from time import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import grove
from .peer.credentials import node_id
from .peer.protocol import PeerError, parse_b64, wire_b64


DOMAIN = 'federation-browser'
LIFETIME = 300


def binding(data):
    kind = data.get('kind')
    challenge, digest = data.get('challenge'), data.get('digest')
    if (kind not in ('invite', 'answer') or not isinstance(challenge, str)
            or not re.fullmatch('[a-f0-9]{32}', challenge) or not isinstance(digest, str)
            or not re.fullmatch('[a-f0-9]{64}', digest)):
        raise PeerError('INVALID_REQUEST', '跨 Grove 连接信息不完整。')
    return {'kind': kind, 'challenge': challenge, 'digest': digest}


def issue(data, realm, origin, key):
    public = key.public_key()
    claim = {**binding(data), 'origin': grove.origin(origin), 'node': node_id(public),
             'realm': realm['id'], 'name': realm['name'], 'issued': int(time())}
    return {'key': wire_b64(public.public_bytes_raw()), 'proof': grove.signed(DOMAIN, claim, key)}


def verify(data, realm, local):
    expected = binding(data)
    try:
        proof = data['attestation']
        key = parse_b64(proof['key'], 32)
        claim = grove.verified(DOMAIN, proof['proof'], key, limit=2048)
        if (claim['node'] != node_id(Ed25519PublicKey.from_public_bytes(key))
                or any(claim[k] != value for k, value in expected.items())
                or not re.fullmatch('grv1-[a-f0-9]{32}', claim['realm'])
                or not isinstance(claim['name'], str) or not 1 <= len(claim['name']) <= 40
                or type(claim['issued']) is not int):
            raise ValueError
        grove.origin(claim['origin'])
    except (PeerError, KeyError, ValueError, TypeError) as exc:
        raise PeerError('DENIED', '无法核对跨 Grove 邀请的节点签名。') from exc
    if not -grove.CLOCK_SKEW <= int(time()) - claim['issued'] <= LIFETIME + grove.CLOCK_SKEW:
        raise PeerError('DENIED', '连接邀请已过期或两侧时钟偏差过大。')
    if claim['realm'] == realm['id'] or claim['node'] == local:
        raise PeerError('DENIED', '请选择另一个独立的 Grove。')
    return {k: claim[k] for k in ('node', 'realm', 'name', 'origin')}

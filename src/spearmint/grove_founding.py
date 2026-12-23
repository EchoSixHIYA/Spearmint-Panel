"""Create independent directories and Mesh roots without moving any service data."""
import json
import secrets
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding

from . import (factors, grove, grove_accounts as accounts, grove_continuity as continuity,
               grove_login, grove_membership, grove_metadata, grove_service_groups, grove_voters as voters,
               mesh_enrollment as mesh)
from .peer import credentials
from .peer.protocol import PeerError, parse_b64, wire_b64
from .state import audit


def check(value, reason='成员、账号或投票配置已变化，请重新预检。'):
    if not value:
        raise PeerError('CONFLICT', reason)


def directory(db):
    row = db.execute('SELECT * FROM grove_realm').fetchone()
    data = grove.directory_data(json.loads(row['manifest']), grove.realm_data(row), allow_expired=True)
    origins = {m['node_id']: m['origin'] for m in grove.members_after_handoff(db, data['members']) if m['enabled']}
    users = []
    for original, member in grove_membership.directory(db, row, data['users']):
        if not member.enabled or not member.person_id:
            continue
        item = {k: original[k] for k in ('id', 'name', 'enabled', 'epoch', 'require_mfa')}
        item.update(person_id=member.person_id, role=member.role)
        if key := accounts.device_key(db, member.member_id):
            item['device_key'] = key
        users.append(item)
    from .grove_metadata import display_name
    return {**data['realm'], 'name': display_name(db, row)}, origins, sorted(users, key=lambda p: p['id'])


def credentials_for(state, db, users):
    """Read local credentials for resealing or an authorized encrypted transfer."""
    records = []
    for profile in users:
        if profile.get('device_key'):
            continue
        uid = profile['id']
        row = db.execute('SELECT verifier FROM grove_login_verifier WHERE user_id=?', (uid,)).fetchone()
        if row:
            _, totp = json.loads(factors.unseal(state, uid, row[0]))
            password = accounts.effective_password(state, db, profile['name'], uid)
            if password and (totp or not profile['require_mfa']):
                records.append({'profile': profile, 'password_hash': password, 'totp': totp})
    return records


def member_material(service, db, selected, origin):
    local, state = service.remote.local_id, service.state
    profile = db.execute('SELECT * FROM mesh_profile').fetchone()
    policy = mesh.load_policy(state, db=db)
    host = mesh.subject_name(local)
    # Ordinary members can be the only public entry to their side. CSR and
    # panel origin alone cannot recover a non-standard Mesh listener.
    result = {'csr': credentials.make_csr(state.signing_key(), host).decode(),
              'port': service.config.mesh_advertise_port or profile['listen_port']}
    if local in selected:
        address, port = voters.voter_endpoint(service.config, policy, profile, origin)
        result.update(address=address, port=port, ca=mesh.initialize_signer(state).read_text())
    return result


def found(realm_id, name, origins, electorate, users, material, now, *, identity_nodes):
    """Only the signed public outputs leave this function. Both signing keys are ephemeral."""
    key = Ed25519PrivateKey.generate()
    realm = {'version': 1, 'id': realm_id, 'name': name, 'public_key': wire_b64(key.public_key().public_bytes_raw()),
             'issuer_node': credentials.node_id(key.public_key()), 'issuer_origin': origins[electorate[0]]}
    data = {'version': 1, 'realm': realm, 'sequence': 1, 'issued_at': now, 'expires_at': now + grove.DIRECTORY_TTL,
            'users': users, 'members': [{'node_id': n, 'origin': origins[n], 'enabled': 1} for n in sorted(origins)]}
    anchor = {'realm_id': realm_id, 'sequence': 1, 'directory_sha256': grove_login.snapshot_digest(data),
              'verifiers_sha256': voters.digest(users), 'voters': electorate, 'founders': sorted(origins),
              'identity_nodes': identity_nodes}
    root = Ed25519PrivateKey.generate()
    ca = credentials.ca_certificate(root)
    policy = {'realm_id': realm_id, 'mesh_id': secrets.token_hex(16), 'legacy_ca': ca.public_bytes(Encoding.PEM).decode(),
              'voters': []}
    leaves = {}
    for node in sorted(origins):
        item, host = material[node], mesh.subject_name(node)
        leaf = credentials.sign_csr(item['csr'].encode(), root, ca, node, host)
        leaves[node] = leaf.public_bytes(Encoding.PEM).decode()
        if node in electorate:
            policy['voters'].append({'node_id': node, 'origin': origins[node], 'host': host, 'leaf': leaves[node],
                                     **{k: item[k] for k in ('address', 'port', 'ca')}})
    ports = {n: material[n]['port'] for n in origins if 'port' in material[n]}
    return {'realm': realm, 'manifest': grove.signed('directory', data, key), 'mesh_ports': ports,
            'anchor': grove.signed('login-continuity', anchor, key), 'policy': policy, 'leaves': leaves}


def inspect_side(side, origins, electorate, users):
    realm = grove.invitation(side['realm'])
    data = grove.directory_data(side['manifest'], realm, allow_expired=True)
    public = parse_b64(realm['public_key'], 32)
    anchor = continuity.snapshot_authorization({'id': realm['id'], 'public_key': public}, data,
                                               side['anchor'], 'login-continuity')
    policy = mesh.read_policy({'policy': side['policy'], 'trusted_proxy': False, 'bind_ip': None})
    ports = side.get('mesh_ports', {})
    check(isinstance(ports, dict) and ports.keys() <= origins.keys()
          and all(type(p) is int and 1024 <= p <= 65535 for p in ports.values())
          and all(ports.get(n, voter.port) == voter.port for n, voter in policy.voters.items()),
          '切换方案中的 Mesh 端口与本组成员不一致。')
    check(data['users'] == users and data['sequence'] == 1 and anchor.get('founders') == sorted(origins)
          and data['members'] == [{'node_id': n, 'origin': origins[n], 'enabled': 1} for n in sorted(origins)]
          and anchor['voters'] == electorate == sorted(policy.voters) and policy.realm == realm['id']
          and side['leaves'].keys() == origins.keys() and anchor['verifiers_sha256'] == voters.digest(users))
    for node, pem in side['leaves'].items():
        leaf = credentials.certificate(pem.encode())
        credentials.validate_mesh_leaf(leaf, policy.roots[:1], node, mesh.subject_name(node))
        if node in policy.voters:
            check(policy.voters[node].leaf == leaf and policy.voters[node].origin == origins[node])
    return policy


def move_groups(state, db, previous, realm, nodes):
    notes = db.execute('SELECT * FROM grove_node_note').fetchall()
    db.execute('DELETE FROM grove_node_note')
    local, public = state.identity()
    for note in notes:
        if note['node_id'] in nodes:
            data = {'realm': realm, 'author': local, 'public_key': wire_b64(public), 'node': note['node_id'],
                    'revision': note['revision'] + 1, 'note': note['note'], **grove_metadata.saved_appearance(note['envelope'])}
            grove_metadata.store_note(db, realm, grove.signed(grove_metadata.NOTE, data, state.signing_key()))
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='grove_service_group'").fetchone():
        return
    check(not db.execute("""SELECT 1 FROM grove_service_group_run
                            WHERE realm=? AND json_extract(job,'$.status')='running'""", (previous,)).fetchone(),
          '服务组正在执行操作，请等待回执后再切换。')
    groups = db.execute('SELECT * FROM grove_service_group WHERE realm=? AND definition IS NOT NULL', (previous,)).fetchall()
    db.execute('DELETE FROM grove_service_group_run WHERE realm=?', (previous,))
    db.execute('DELETE FROM grove_service_group WHERE realm=?', (previous,))
    definitions = grove_service_groups.Definitions(state, local, initialize=False)
    for row in groups:
        definition = json.loads(row['definition'])
        original = definition['members']
        definition['members'] = [m for m in original if m['node_id'] in nodes]
        if definition['members']:
            # A group straddling a split becomes two independent groups. They
            # must not overwrite each other if both Groves are later reunited.
            group_id = row['id']
            if previous != realm and len(original) != len(definition['members']):
                group_id = voters.digest([realm, group_id])[:32]
            definitions.store(db, realm, definitions.signed(realm, group_id, row['revision'] + 1, definition))


def replace_mesh(db, local, policy, leaves):
    # Retain existing same-side neighbor settings. No trust or grants cross the boundary.
    db.execute('PRAGMA defer_foreign_keys=ON')
    db.execute('DELETE FROM peer WHERE node_id NOT IN (SELECT key FROM json_each(?))', (json.dumps(leaves),))
    existing = {row[0] for row in db.execute('SELECT node_id FROM peer')}
    for table in ('mesh_enrollment_local', 'peer_grant', 'peer_challenge', 'peer_address_cache'):
        db.execute('DELETE FROM ' + table)
    db.execute('''UPDATE mesh_profile SET mesh_id=?,ca_pem=?,local_pem=?,address_generation=lower(hex(randomblob(16))),
                  address_record=NULL,address_sequence=0,address_issued_at=0''',
               (policy.mesh, policy.roots_pem(), leaves[local].encode()))
    for node, pem in leaves.items():
        if node == local:
            continue
        leaf = credentials.certificate(pem.encode())
        db.execute('''INSERT INTO peer(node_id,mesh_id,host,fingerprint,remote_pem,enabled,routed,write_epoch)
                      VALUES(?,?,?,?,?,1,1,lower(hex(randomblob(16))))
                      ON CONFLICT(node_id) DO UPDATE SET mesh_id=excluded.mesh_id,host=excluded.host,
                      fingerprint=excluded.fingerprint,remote_pem=excluded.remote_pem,write_epoch=excluded.write_epoch''',
                   (node, policy.mesh, mesh.subject_name(node), credentials.fingerprint(leaf), pem.encode()))
        db.execute('INSERT OR IGNORE INTO peer_directory(peer_id) VALUES (?)', (node,))
        if node not in existing and node in policy.voters:
            endpoint = policy.voters[node]
            db.execute('INSERT INTO peer_neighbor(node_id,source_ip,port) VALUES(?,?,?)',
                       (node, endpoint.address, endpoint.port))
            audit(db, 'grove', endpoint.address, 'mesh.voter_endpoint_added', node)
    check(not db.execute('PRAGMA foreign_key_check').fetchone(), '本机仍有未完成的成员引用。')


def install(state, db, side, previous, receipt, sealed=None):
    from . import grove_identity_pool as pool
    local = state.identity()[0]
    realm = side['realm']
    manifest = grove.directory_data(side['manifest'], realm, allow_expired=True)
    policy = mesh.read_policy({'policy': side['policy'], 'trusted_proxy': False, 'bind_ip': None})
    rosters = pool.side_rosters(side)
    records = (pool.staged(state, receipt['id'], sealed) if sealed is not None
               else pool.local_records(state, db, manifest['users'], rosters))
    check(records.keys() == {uid for uid, nodes in rosters.items() if local in nodes},
          '登录校验副本尚未就绪。')
    if local in policy.voters:
        check(credentials.certificate((state.directory / mesh.SIGNING_CA).read_bytes()) == policy.voters[local].authority)
    replace_mesh(db, local, policy, side['leaves'])
    db.execute('DELETE FROM session WHERE grove_replica=1 OR account_id IN (SELECT account_id FROM grove_account)')
    db.execute('UPDATE panel_account SET enabled=0 WHERE id IN (SELECT account_id FROM grove_account)')
    db.execute('UPDATE grove_account SET valid_until=-1')
    for table in ('login_flow', 'login_password', 'login_role', 'login_role_vote', 'login_revocation',
                  'login_recovery_vote', 'member_admission', 'member_admission_vote', 'member_departure',
                  'member', 'login_continuity'):
        db.execute('DELETE FROM grove_' + table)
    db.execute('''UPDATE grove_realm SET id=?,name=?,public_key=?,issuer_node=?,issuer_origin=?,sequence=1,
                  manifest=?,frozen='',issuer_paused=0,is_issuer=0''',
               (realm['id'], realm['name'], parse_b64(realm['public_key'], 32), realm['issuer_node'],
                realm['issuer_origin'], json.dumps(side['manifest'])))
    db.executemany('INSERT INTO grove_member VALUES(:node_id,:origin,1)', manifest['members'])
    grove_login.import_public_snapshot(db, manifest, voters.digest(manifest['users']))
    pool.install(state, db, records, replace=True)
    db.execute('''INSERT INTO grove_login_continuity(singleton,sequence,anchor,lease_until) VALUES(1,1,?,?)''',
               (json.dumps(side['anchor']), int(time.time()) + continuity.LEASE_SECONDS))
    saved = voters.local_state(db)
    ports = {n: v.port for n, v in policy.voters.items()}
    ports.update(side.get('mesh_ports', {}))
    saved.update(bootstrap_policy=policy.core, last_transition=receipt, mesh_ports=ports)
    if previous != realm['id']:
        saved['login_predecessor'] = previous
    voters.save_local_state(db, saved)
    move_groups(state, db, previous, realm['id'], side['leaves'])
    continuity.read_anchor(db)
    audit(db, receipt['actor'], 'grove', 'grove.transition_completed', receipt['id'])

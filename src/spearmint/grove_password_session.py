"""Obtain a signed management session as part of an ordinary Grove login."""
import asyncio
from secrets import token_urlsafe
import time
from types import SimpleNamespace

from . import auth, grove, grove_accounts, grove_authorization, grove_availability, grove_login
from . import grove_identity_pool as pool, grove_continuity, grove_device_login, grove_membership, grove_voters
from .peer import quarantine
from .peer.grove_endpoints import trusted_members
from .peer.grove_service_admin import admin_revision, parse_identity, require_member
from .peer.protocol import PeerError, wire_b64


METHOD = 'grove.login.session.v1'
CHECK = 'grove-password-verification-v1'
UNAVAILABLE = 'GROVE_LOGIN_UNAVAILABLE'


def unavailable():
    return PeerError(UNAVAILABLE, '登录校验或管理授权暂未达到多数，请检查节点连接后重试。')


def eligible(db, local, anchor):
    members = trusted_members(db, local, operational=True)
    if not members:
        return set()
    roster = set(anchor['voters']) | set(anchor['_identity_nodes'])
    return roster.intersection(members.origins) - quarantine.entries(db).keys()


def has_verifier(db, identity):
    return db.execute('SELECT 1 FROM grove_login_verifier WHERE user_id=? AND epoch=?',
                      (identity[1], identity[2])).fetchone() is not None


def compatible(db, state, pair, request, *, check_only=False):
    local = state.identity()[0]
    if pair is not None:
        require_member(db, local, pair)
    grove_availability.require_current(db)
    location, anchor = grove_authorization.context(db)
    scopes = request['scopes']
    now = int(time.time())
    issued = request['issued_at']
    identity = parse_identity(request['identity'])
    anchor = pool.for_account(db, anchor, identity[1])
    roster = anchor['_identity_nodes'] if check_only else anchor['voters']
    fields = {*location, 'identity', 'source', 'session', 'scopes', 'seed_executor', 'joining',
              'issued_at', 'expires_at', 'session_until', 'nonce'}
    if (scopes not in (grove_authorization.ADMIN_SIGNIN, grove_authorization.ACCOUNT_SIGNIN)
            or set(request) != fields or request['seed_executor'] is not None or request['joining'] is not None
            or local not in roster or (pair.node_id if pair else local) != request['source']
            or not isinstance(request['session'], str) or len(request['session']) != 64
            or not isinstance(request['nonce'], str) or len(request['nonce']) != 32
            or any(request.get(field) != value for field, value in location.items())
            or type(issued) is not int or not now - grove_authorization.LIFETIME < issued <= now + grove.CLOCK_SKEW
            or request['expires_at'] != issued + grove_authorization.LIFETIME
            or request['session_until'] != issued + auth.SESSION_SECONDS
            or identity != admin_revision(db, anchor['realm_id'], identity[1],
                                         require_admin=scopes == grove_authorization.ADMIN_SIGNIN)
            or grove_accounts.device_key(db, identity[1]) is not None):
        raise PeerError('DENIED', 'This voter cannot verify the requested password session')
    return anchor, has_verifier(db, identity)


def ballot(state, request, kind=grove_authorization.LOGIN_VOTE):
    key = state.signing_key()
    data = grove_authorization.login_vote_data(request)
    return grove.signed(kind,
                        {**data, 'public_key': wire_b64(key.public_key().public_bytes_raw())}, key)


def enough_checks(anchor, signers):
    roster = set(anchor['_identity_nodes'])
    return len(roster.intersection(signers)) > len(roster) // 2


def confirm(db, state, anchor, request, checks):
    """Each voter verifies fresh, independent evidence before casting its own vote."""
    if not isinstance(checks, list) or len(checks) > len(anchor['_identity_nodes']):
        raise PeerError('DENIED', 'Invalid login evidence')
    active = eligible(db, state.identity()[0], anchor)
    valid = grove_authorization.verified_login_votes(anchor, request, checks, kind=CHECK)
    if not enough_checks(anchor, active.intersection(valid)):
        raise PeerError('DENIED', 'Insufficient active password verifiers')
    return {'vote': ballot(state, request)}


def successor(proof, proposal):
    """Rebind only a verified, non-delegated password login. Never extend its lifetime."""
    if not isinstance(proof, dict) or proof.keys() != {'grant', 'login_votes'}:
        return None
    grant = grove_authorization.unsigned(proof['grant'])
    if (grant['configuration'] != proposal['previous'] or grant['identity'] != proposal['identity']
            or grant['scopes'] != grove_authorization.ADMIN_SIGNIN or 'session_until' not in grant):
        return None
    return {**grant, 'configuration': grove_voters.digest(proposal)}


def stage_successor(state, previous, request, voters, votes):
    """Save a quorum-endorsed successor before broadcasting the committed change."""
    from .update_worker import write_record

    valid = grove_authorization.verified_login_votes({'voters': voters}, request, votes)
    if len(valid) <= len(voters) // 2:
        raise unavailable()
    # Serialize against logout. Only rotate a still-active local cache entry,
    # never create a session from a background job or a remote request.
    with state.connect(write=True) as db:
        owners = (SimpleNamespace(token_hash=row[0]) for row in db.execute('SELECT token_hash FROM session WHERE grove_replica=1'))
        owner = next((s for s in owners if grove_authorization.session_binding(s) == request['session']), None)
        if owner is None or auth.active_session(db, owner.token_hash, int(time.time())) is None:
            return
        current, _ = grove_authorization.session_grant(db, state, owner, state.identity()[0], 'voters')
        if current != previous:
            return
        proof = {'grant': grove.signed(grove_authorization.GRANT, request, state.signing_key()),
                 'login_votes': list(valid.values())}
        write_record(grove_authorization.service_session_path(state, owner), {'login': proof, 'previous_login': previous})


def receive(state, pair, payload):
    try:
        request = payload['request']
        check_only = payload.get('check_only') is True
        fields = {'request', 'check_only'} if check_only else {'request'}
        with state.connect(read_only=True) as db:
            db.execute('BEGIN')
            anchor, available = compatible(db, state, pair, request, check_only=check_only)
            if not check_only:
                if payload.keys() == {'request', 'checks'}:
                    return confirm(db, state, anchor, request, payload['checks'])
                if payload.keys() == fields:
                    return {'available': False, 'confirmation': True}
                raise PeerError('DENIED', 'Voter confirmation requires independent login evidence')
            if not available:
                raise PeerError('DENIED', 'No matching login verifier')
        if payload.keys() == fields:
            return {'available': True}
        if pair is None or payload.keys() != fields | {'username', 'password', 'code'}:
            raise ValueError
        username, password, code = payload['username'], payload['password'], payload['code']
        if (not isinstance(username, str) or not 0 < len(username) <= 64
                or not isinstance(password, str) or not 0 < len(password) <= 256
                or code is not None and (not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit())):
            raise ValueError
        with grove_login.verified_password(state, username, password, code, pair.node_id) as (db, verifier, factor):
            if (verifier is not None and verifier['user_id'] == request['identity'][1]
                    and (request['scopes'] != grove_authorization.ADMIN_SIGNIN or factor)):
                anchor, available = compatible(db, state, pair, request, check_only=check_only)
                if not available:
                    raise PeerError('DENIED', 'Login verifier changed')
                db.execute('DELETE FROM login_attempt WHERE address=? AND account_key=?',
                           (pair.node_id, auth.digest(username)))
                return {'check': ballot(state, request, CHECK)}
        raise PeerError('DENIED', 'The voter could not verify the Grove login')
    except auth.LoginLimited as error:
        raise PeerError('BUSY', 'The voter is limiting login attempts') from error
    except (IndexError, KeyError, TypeError, ValueError) as error:
        raise PeerError('INVALID_REQUEST', 'Invalid Grove password session') from error


def request_for(state, owner):
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        row = auth.active_session(db, owner.token_hash, int(time.time()))
        if row is None or not row['grove_replica'] or row['valid_until'] != 0:
            return None
        _, anchor = grove_authorization.context(db)
        administrator = row['role'] == 'node_admin'
        if administrator and row['mfa_at'] is None:
            return None
        node = state.identity()[0]
        scopes = grove_authorization.ADMIN_SIGNIN if administrator else grove_authorization.ACCOUNT_SIGNIN
        identity = admin_revision(db, anchor['realm_id'], row['grove_user'], require_admin=administrator)
        request = grove_authorization.challenge(db, owner, node, identity, scopes)
        return request, pool.for_account(db, anchor, identity[1]), []


def begin(state, username, password, code, address):
    """Select the verifier before checking credentials. Never retry a local rejection elsewhere."""
    with state.connect(read_only=True) as db:
        local = db.execute('SELECT user_id FROM grove_login_verifier WHERE username=?', (username,)).fetchone()
        if local:
            current = grove_continuity.read_anchor(db)
            if current and state.identity()[0] not in pool.for_account(db, current[1], local[0])['_identity_nodes']:
                local = None
    if local:
        return grove_login.login(state, username, password, code, address), None

    # Commit the attempt before any Mesh work. No session exists while votes are pending.
    now = int(time.time())
    with auth.authentication_attempt(state, address, now, username=username) as (db, _):
        if not grove_availability.status(db, now)['identity_changes'] or not grove_login.usable_replica(db, now):
            raise unavailable()
        profile = grove_device_login.profile_for(db, username)
        if (not profile or profile['name'] != username or not profile['enabled']
                or grove_accounts.device_key(db, profile['id']) is not None
                or db.execute('SELECT 1 FROM grove_login_revocation WHERE user_id=?', (profile['id'],)).fetchone()):
            auth.auth_rejection(db, None, address, 'grove.login_rejected', 'VERIFIER_INVALID')
            return None, None
        _, anchor = grove_authorization.context(db)
        member = grove_membership.resolve(db, anchor['realm_id'], profile['id'])
        admin = member.role == 'node_admin'
        scopes = grove_authorization.ADMIN_SIGNIN if admin else grove_authorization.ACCOUNT_SIGNIN
        token = token_urlsafe(32)
        owner = SimpleNamespace(token_hash=auth.digest(token))
        request = grove_authorization.challenge(db, owner, state.identity()[0], member.revision(db), scopes)
        return None, (token, request, pool.for_account(db, anchor, profile['id']))


def finish(state, address, username, token, proof):
    """Only a fresh, locally initiated challenge may create a password session."""
    owner = SimpleNamespace(token_hash=auth.digest(token))
    with state.connect(write=True) as db:
        now = int(time.time())
        grant = grove_authorization.unsigned(proof['grant'])
        if (not grove_login.usable_replica(db, now) or not grove_availability.status(db, now)['identity_changes']
                or now >= grant['expires_at']):
            raise unavailable()
        # Retain the public device-login endpoint's ban on externally submitted password votes.
        identity = grove_authorization.verify(db, proof, state.identity()[0], 'self', owner=owner, at=now)
        member = grove_membership.resolve(db, identity[0], identity[1])
        profile = grove_device_login.profile_for(db, username)
        if not profile or profile['id'] != member.member_id or member.name != username:
            raise unavailable()
        session = grove_login.issue_member_session(db, member, address, now, profile['require_mfa'],
                                                  token=token, created_at=grant['issued_at'])
        grove_authorization.remember_service_session(state, owner, proof, now)
        return session


async def complete(state, remote, pending, username, password, code, address):
    token, request, anchor = pending
    proof, reason = await collect(state, remote, request, anchor, [], username, password, code)
    if proof:
        return await remote.work(finish, state, address, username, token, proof)
    if reason == 'DENIED':
        def reject():
            with state.connect(write=True) as db:
                auth.auth_rejection(db, None, address, 'grove.login_rejected', 'VERIFIER_INVALID')
        await remote.work(reject)
        return None
    if reason == 'BUSY':
        raise auth.LoginLimited()
    raise unavailable()


async def authorize(state, remote, token, username, password, code):
    owner = SimpleNamespace(token_hash=auth.digest(token))
    try:
        prepared = await remote.work(request_for, state, owner)
    except PeerError:
        return False
    if prepared is None:
        return False
    request, anchor, votes = prepared
    proof, _ = await collect(state, remote, request, anchor, votes, username, password, code, verified_here=True)
    if not proof:
        return False
    try:
        await remote.work(save, state, owner, proof)
    except PeerError:
        return False
    return True


def active_targets(state, anchor):
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        return eligible(db, state.identity()[0], anchor)


async def collect(state, remote, request, anchor, votes, username, password, code, *, verified_here=False):
    current = set(anchor['voters'])
    verifiers = set(anchor['_identity_nodes'])
    majority = len(current) // 2 + 1
    local = remote.local_id
    witnesses, voters = set(), set()
    approved = grove_authorization.verified_login_votes(anchor, request, votes)
    checks = {}
    if verified_here and local in verifiers:
        checks[local] = ballot(state, request, CHECK)
    denied, busy = set(), set()

    async def ask(node, params):
        try:
            if node == local:
                reply = await remote.work(receive, state, None, params)
            else:
                # A silent voter must not consume the entire login deadline
                # when the remaining peers can already form both quorums.
                probe_only = 'password' not in params and 'checks' not in params
                async with asyncio.timeout(3 if probe_only else None):
                    reply = await remote.call(node, METHOD, params)
            return node, reply if isinstance(reply, dict) else {}
        except PeerError as error:
            if error.code == 'BUSY':
                busy.add(node)
            if error.code == 'DENIED' and 'password' in params:
                denied.add(node)
        except (OSError, TimeoutError):
            pass
        return node, {}

    async def consult(nodes, body, done):
        tasks = [asyncio.create_task(ask(n, body(n))) for n in nodes]
        try:
            for result in asyncio.as_completed(tasks):
                node, reply = await result
                if done(node, reply):
                    break
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    def voter(node, reply):
        if reply.get('confirmation') is True:
            voters.add(node)
        return len(voters) >= majority + 1

    def verifier(node, reply):
        if reply == {'available': True}:
            witnesses.add(node)

    def record(node, reply):
        if 'check' in reply and node in grove_authorization.verified_login_votes(
                anchor, request, [reply['check']], kind=CHECK):
            checks[node] = reply['check']
        return enough_checks(anchor, checks)

    def endorse(node, reply):
        if 'vote' in reply and node in grove_authorization.verified_login_votes(anchor, request, [reply['vote']]):
            approved[node] = reply['vote']
        return len(approved) >= majority

    async def acquire():
        active = await remote.work(active_targets, state, anchor)
        if local not in active:
            checks.pop(local, None)
        verify = {'request': request, 'check_only': True}
        # An authenticated probe cannot consume a code. Neither role implies the other.
        await asyncio.gather(consult(current & active, lambda _: {'request': request}, voter),
                             consult((verifiers & active) - {local}, lambda _: verify, verifier))
        if len(voters) < majority or not enough_checks(anchor, witnesses | checks.keys()):
            return
        if not enough_checks(anchor, checks):
            await consult(witnesses, lambda _: {**verify, 'username': username, 'password': password, 'code': code},
                          record)
        if enough_checks(anchor, checks):
            evidence = {'request': request, 'checks': list(checks.values())}
            await consult(voters, lambda _: evidence, endorse)

    if len(approved) < majority:
        try:
            async with asyncio.timeout(10):
                await acquire()
        except TimeoutError:
            pass
    if len(approved) < majority:
        rejected = enough_checks(anchor, denied)
        return None, 'DENIED' if rejected else 'BUSY' if busy else UNAVAILABLE
    proof = {'grant': grove.signed(grove_authorization.GRANT, request, state.signing_key()),
             'login_votes': list(approved.values())}
    return proof, None


def save(state, owner, proof):
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        now = int(time.time())
        if auth.active_session(db, owner.token_hash, now) is None:
            raise PeerError('DENIED', 'Grove session expired')
        grove_authorization.verify(db, proof, state.identity()[0], 'self', owner=owner, at=now)
    grove_authorization.remember_service_session(state, owner, proof, now)

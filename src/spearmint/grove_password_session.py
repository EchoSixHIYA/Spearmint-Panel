"""Obtain a signed management session as part of an ordinary Grove login."""
import asyncio
from secrets import token_urlsafe
import time
from types import SimpleNamespace

from . import auth, grove, grove_accounts, grove_authorization, grove_availability, grove_login
from . import grove_device_login, grove_membership, grove_voters
from .peer.grove_service_admin import admin_revision, parse_identity, require_member
from .peer.protocol import PeerError, wire_b64


METHOD = 'grove.login.session.v1'
UNAVAILABLE = 'GROVE_LOGIN_UNAVAILABLE'


def unavailable():
    return PeerError(UNAVAILABLE, '当前可验证登录的 Grove 投票节点不足，请检查连接后重试。')


def compatible(db, state, pair, request):
    require_member(db, state.identity()[0], pair)
    grove_availability.require_current(db)
    location, anchor = grove_authorization.context(db)
    scopes = request['scopes']
    now = int(time.time())
    issued = request['issued_at']
    identity = parse_identity(request['identity'])
    fields = {*location, 'identity', 'source', 'session', 'scopes', 'seed_executor', 'joining',
              'issued_at', 'expires_at', 'session_until', 'nonce'}
    if (scopes not in (grove_authorization.ADMIN_SIGNIN, grove_authorization.ACCOUNT_SIGNIN)
            or set(request) != fields or request['seed_executor'] is not None or request['joining'] is not None
            or state.identity()[0] not in anchor['voters'] or pair.node_id != request['source']
            or any(request.get(field) != value for field, value in location.items())
            or type(issued) is not int or not now - grove_authorization.LIFETIME < issued <= now + grove.CLOCK_SKEW
            or request['expires_at'] != issued + grove_authorization.LIFETIME
            or request['session_until'] != issued + auth.SESSION_SECONDS
            or identity != admin_revision(db, anchor['realm_id'], identity[1],
                                         require_admin=scopes == grove_authorization.ADMIN_SIGNIN)
            or grove_accounts.device_key(db, identity[1]) is not None
            or not db.execute('SELECT 1 FROM grove_login_verifier WHERE user_id=?', (identity[1],)).fetchone()):
        raise PeerError('DENIED', 'This voter cannot verify the requested password session')


def ballot(state, request):
    key = state.signing_key()
    data = grove_authorization.login_vote_data(request)
    return grove.signed(grove_authorization.LOGIN_VOTE,
                        {**data, 'public_key': wire_b64(key.public_key().public_bytes_raw())}, key)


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
        with state.connect(read_only=True) as db:
            db.execute('BEGIN')
            compatible(db, state, pair, request)
        if payload.keys() == {'request'}:
            return {'available': True}
        if payload.keys() != {'request', 'username', 'password', 'code'}:
            raise ValueError
        username, password, code = payload['username'], payload['password'], payload['code']
        if (not isinstance(username, str) or not 0 < len(username) <= 64
                or not isinstance(password, str) or not 0 < len(password) <= 256
                or code is not None and (not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit())):
            raise ValueError
        with grove_login.verified_password(state, username, password, code, pair.node_id) as (db, verifier, factor):
            if (verifier is not None and verifier['user_id'] == request['identity'][1]
                    and (request['scopes'] != grove_authorization.ADMIN_SIGNIN or factor)):
                compatible(db, state, pair, request)
                db.execute('DELETE FROM login_attempt WHERE address=? AND account_key=?',
                           (pair.node_id, auth.digest(username)))
                return {'vote': ballot(state, request)}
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
        votes = [ballot(state, request)] if node in anchor['voters'] else []
        return request, anchor, votes


def begin(state, username, password, code, address):
    """Select the verifier before checking credentials. Never retry a local rejection elsewhere."""
    with state.connect(read_only=True) as db:
        local = db.execute('SELECT 1 FROM grove_login_verifier WHERE username=?', (username,)).fetchone()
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
        return None, (token, request, anchor)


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
    proof, _ = await collect(state, remote, request, anchor, votes, username, password, code)
    if not proof:
        return False
    try:
        await remote.work(save, state, owner, proof)
    except PeerError:
        return False
    return True


async def collect(state, remote, request, anchor, votes, username, password, code):
    majority = len(anchor['voters']) // 2 + 1
    needed = majority - len(votes)
    targets = [node for node in anchor['voters'] if node != remote.local_id]
    if len(targets) < needed:
        return None, UNAVAILABLE
    ready = asyncio.Event()
    available = checked = 0
    denied = busy = 0

    async def voter(node):
        nonlocal available, checked
        try:
            if await remote.call(node, METHOD, {'request': request}) != {'available': True}:
                return None, None
            available += 1
        except PeerError as error:
            return None, 'BUSY' if error.code == 'BUSY' else None
        finally:
            checked += 1
            if available >= needed or checked == len(targets):
                ready.set()
        # Do not consume a one-time code when too few verifiers are reachable.
        # Only voters that confirmed eligibility receive credentials over Mesh TLS.
        await ready.wait()
        if available < needed:
            return None, None
        try:
            data = {'request': request, 'username': username, 'password': password, 'code': code}
            reply = await remote.call(node, METHOD, data)
            return (reply.get('vote') if isinstance(reply, dict) else None), None
        except PeerError as error:
            return None, error.code

    tasks = [asyncio.create_task(voter(node)) for node in targets] if needed else []
    try:
        async with asyncio.timeout(10):
            for reply in asyncio.as_completed(tasks):
                result, error = await reply
                denied += error == 'DENIED'
                busy += error == 'BUSY'
                if denied >= majority:
                    break
                if result:
                    votes = list(grove_authorization.verified_login_votes(anchor, request, [*votes, result]).values())
                    if len(votes) >= majority:
                        break
    except TimeoutError:
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
    if len(votes) < majority:
        return None, 'DENIED' if denied >= majority else 'BUSY' if busy else UNAVAILABLE
    proof = {'grant': grove.signed(grove_authorization.GRANT, request, state.signing_key()), 'login_votes': votes}
    return proof, None


def save(state, owner, proof):
    with state.connect(read_only=True) as db:
        db.execute('BEGIN')
        now = int(time.time())
        if auth.active_session(db, owner.token_hash, now) is None:
            raise PeerError('DENIED', 'Grove session expired')
        grove_authorization.verify(db, proof, state.identity()[0], 'self', owner=owner, at=now)
    grove_authorization.remember_service_session(state, owner, proof, now)

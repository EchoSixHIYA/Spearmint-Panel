"""Named accounts while the first node still publishes the Grove directory."""
import secrets
import time

from . import auth, factors, grove, grove_accounts
from .peer.protocol import PeerError
from .state import audit


PENDING = 'grove-invite'
FIRST_FACTOR = b'grove:first-factor:v1'


def active(db):
    return db.execute("""SELECT * FROM grove_realm WHERE is_issuer=1 AND issuer_paused=0 AND frozen=''
                         AND NOT EXISTS (SELECT 1 FROM grove_login_continuity)""").fetchone()


def available(state):
    with state.connect(read_only=True) as db:
        return active(db) is not None


def prepare_password(password):
    if not isinstance(password, str) or not 12 <= len(password) <= 256:
        raise PeerError('INVALID_REQUEST', '设置至少 12 个字符的密码。')
    if not auth.PASSWORD_SLOTS.acquire(blocking=False):
        raise auth.LoginLimited(1)
    try:
        return auth.PASSWORD.hash(password)
    finally:
        auth.PASSWORD_SLOTS.release()


def run(state, action, body, address, actor=None):
    name = body.username
    if action not in {'invite', 'create', 'register'}:
        raise PeerError('CONFLICT', '请使用本机账号恢复入口。')
    if action == 'register':
        with auth.authentication_attempt(state, address, int(time.time()), username='grove-invite:' + name):
            pass
    invite = action == 'invite'
    code = secrets.token_urlsafe(32) if invite else None
    password = PENDING if invite else prepare_password(body.password)
    with state.lock('maintenance.lock'), state.connect(write=True) as db:
        realm = active(db)
        if not realm:
            raise PeerError('CONFLICT', 'Grove 身份目录已变更，请刷新。')
        now = int(time.time())
        previous = db.execute('SELECT * FROM panel_account WHERE username=?', (name,)).fetchone()
        pending = previous and not previous['enabled'] and previous['password_hash'] == PENDING
        if action == 'register':
            if not pending or not db.execute("""SELECT 1 FROM panel_factor_enrollment
                    WHERE account_id=? AND auth_epoch=? AND expires_at>? AND token_hash=?""",
                    (previous['id'], previous['auth_epoch'], now, auth.digest(body.code))).fetchone():
                raise PeerError('DENIED', '账号邀请已失效或已使用。')
            role = previous['role']
            db.execute('DELETE FROM login_attempt WHERE address=? AND account_key=?',
                       (address, auth.digest('grove-invite:' + name)))
        else:
            if actor is None or actor.grove:
                raise PeerError('DENIED', '请使用当前 Grove 创建节点的管理员账号。')
            session = auth.active_session(db, actor.token_hash, now)
            if session is None or session['id'] != actor.account_id or session['role'] != 'node_admin':
                raise PeerError('DENIED', '需要当前管理员会话。')
            if previous and not pending:
                raise PeerError('CONFLICT', '账号名已被使用。')
            role = body.role
        user = previous['id'] if previous else 'acct1-' + secrets.token_hex(16)
        if previous:
            factors.revoke_account_sessions(db, user)
            db.execute('UPDATE panel_account SET password_hash=?,enabled=?,role=? WHERE id=?',
                       (password, not invite, role, user))
        else:
            db.execute("""INSERT INTO panel_account(id,username,password_hash,role,operation_actor,enabled,require_mfa)
                          VALUES (?,?,?,?,?,?,1)""", (user, name, password, role, user, not invite))
        # Disabled invitations never authenticate. After redemption the marker
        # only permits a first TOTP enrollment, never a management session.
        db.execute("""INSERT INTO panel_factor_enrollment(account_id,token_hash,auth_epoch,expires_at,method)
                      SELECT id,?,auth_epoch,?,'totp' FROM panel_account WHERE id=?""",
                   (auth.digest(code) if invite else FIRST_FACTOR, now + grove_accounts.INVITE_AGE if invite else 2**62, user))
        grove.publish(state, db, realm)
        audit(db, actor.operation_actor if actor else user, address, 'grove.account_changed',
              grove.user_id(realm['id'], user), reason=action)
    return {'confirmed': 1, **({'code': code} if invite else {})}


def first_enrollment(db, account):
    return active(db) is not None and db.execute("""SELECT 1 FROM panel_factor_enrollment
        WHERE account_id=? AND auth_epoch=? AND token_hash=? AND method='totp'""",
        (account['id'], account['auth_epoch'], FIRST_FACTOR)).fetchone() is not None

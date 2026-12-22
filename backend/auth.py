"""Local accounts. The only privileged identity is provisioned from the host CLI."""
import getpass
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import sys
import threading
from collections import deque
from time import monotonic

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse

from .store import audit, db, now, rows

ADMIN = 'admin'
LEGACY_ADMIN = 'logscan'
HTTPS = os.getenv('LOGSCAN_HTTPS') == '1'
COOKIE = '__Host-logscan' if HTTPS else 'logscan_session'
LIFETIME = 12 * 3600
ITERATIONS = 600_000
MIN_PASSWORD = 8
MAX_PASSWORD = 128
router = APIRouter(prefix='/api')
_hash_slots = threading.BoundedSemaphore(2)
_lock = threading.Lock()
_failures = {}


def init_accounts():
    with db() as c:
        c.executescript("""
            create table if not exists users(
                username text primary key, password_hash text not null,
                enabled integer not null default 1, must_change integer not null,
                created integer not null, last_login integer);
            create table if not exists sessions(
                digest text primary key, username text not null, expires integer not null);
            create index if not exists user_sessions on sessions(username);
        """)
        c.execute('begin immediate')
        if c.execute('select 1 from users where username=?', (LEGACY_ADMIN,)).fetchone():
            if c.execute('select 1 from users where lower(username)=?', (ADMIN,)).fetchone():
                raise RuntimeError('管理员改名失败，admin 账号已存在，请先处理同名账号')
            # Keep the original password, preferences and active sessions together.
            c.execute('update users set username=? where username=?', (ADMIN, LEGACY_ADMIN))
            c.execute('update sessions set username=? where username=?', (ADMIN, LEGACY_ADMIN))
            if c.execute("select 1 from sqlite_master where type='table' and name='audit'").fetchone():
                audit(c, '管理员改名', f'{LEGACY_ADMIN} → {ADMIN}')
        if 'theme' not in {row['name'] for row in c.execute('pragma table_info(users)')}:
            c.execute("""alter table users add column theme text not null default 'dark'
                         check(theme in ('dark','light'))""")


def valid_password(password):
    return (isinstance(password, str) and MIN_PASSWORD <= len(password) <= MAX_PASSWORD
            and bool(password.strip()))


def password_hash(password, salt=None, rounds=ITERATIONS):
    if not valid_password(password):
        raise ValueError(f'密码需为 {MIN_PASSWORD} 至 {MAX_PASSWORD} 个字符，不能全为空格')
    salt = salt or secrets.token_hex(16)
    with _hash_slots:
        key = hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), rounds)
    return f'pbkdf2_sha256${rounds}${salt}${key.hex()}'


def matches(password, encoded):
    if not valid_password(password):
        return False
    _, rounds, salt, _ = encoded.split('$')
    return hmac.compare_digest(password_hash(password, salt, int(rounds)), encoded)


def bootstrap(password):
    init_accounts()
    encoded = password_hash(password)
    with db() as c:
        if not c.execute("""insert or ignore into users(username,password_hash,must_change,created)
                            values(?,?,0,?)""", (ADMIN, encoded, now())).rowcount:
            raise ValueError('管理员已存在，不能重复初始化')


def username(data):
    name = data.get('username')
    if not isinstance(name, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{2,31}', name.strip()):
        raise ValueError('用户名需为 3 至 32 位，以字母或数字开头，可包含 . _ -')
    return name.strip().lower()


def public(row):
    return dict(username=row['username'], admin=row['username'] == ADMIN,
                mustChange=bool(row['must_change']), enabled=bool(row['enabled']),
                created=row['created'], lastLogin=row['last_login'])


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def session(c, request):
    token = request.cookies.get(COOKIE, '')
    if token:
        return c.execute("""select u.* from sessions s join users u on u.username=s.username
                            where digest=? and expires>? and u.enabled=1""",
                         (digest(token), now())).fetchone()


def authorize(request):
    path = request.scope['path']
    if path in ('/api/auth/login', '/api/auth/session'):
        return
    with db() as c:
        user = session(c, request)
    if not user:
        return JSONResponse({'error': '登录已过期，请重新登录'}, 401)
    request.state.user = public(user)
    if path in ('/api/auth/password', '/api/auth/logout', '/api/auth/theme'):
        return
    if user['must_change']:
        return JSONResponse({'error': '请先修改初始密码'}, 403)
    if user['username'] != ADMIN:
        if request.method != 'GET' or not re.fullmatch(r'/api/(state|issue/[a-f0-9]+)', path):
            return JSONResponse({'error': '仅管理员可执行此操作'}, 403)


@router.get('/auth/session')
def current(request: Request):
    with db() as c:
        user = session(c, request)
        ready = bool(c.execute('select 1 from users where username=?', (ADMIN,)).fetchone())
        return dict(ready=ready, user=dict(public(user), theme=user['theme']) if user else None)


@router.post('/auth/theme')
def set_theme(request: Request, data: dict):
    theme = data.get('theme')
    if set(data) != {'theme'} or theme not in ('dark', 'light'):
        raise ValueError('请选择深色或浅色主题')
    with db() as c:
        changed = c.execute("""update users set theme=? where enabled=1 and username=(
                               select username from sessions where digest=? and expires>?)""",
                            (theme, digest(request.cookies[COOKIE]), now()))
        if not changed.rowcount:
            return JSONResponse({'error': '登录已过期，请重新登录'}, 401)
    return dict(theme=theme)


def check_attempts(request):
    # The HTTPS reverse proxy overwrites X-Forwarded-For with the peer address.
    peer = request.headers.get('x-forwarded-for') if HTTPS else None
    key = peer or (request.client.host if request.client else 'local')
    t = monotonic()
    with _lock:
        if len(_failures) >= 2048:
            for ip in list(_failures):
                if not _failures[ip] or _failures[ip][-1] <= t - 60:
                    del _failures[ip]
        if len(_failures) >= 2048 and key not in _failures:
            return None
        attempts = _failures.setdefault(key, deque())
        while attempts and attempts[0] <= t - 60:
            attempts.popleft()
        if len(attempts) >= 10:
            return None
        attempts.append(t)
        return key, t


def throttled():
    return JSONResponse({'error': '尝试次数过多，请一分钟后再试'}, 429, headers={'Retry-After': '60'})


@router.post('/auth/login')
def login(request: Request, response: Response, data: dict):
    attempt = check_attempts(request)
    if not attempt:
        return throttled()
    name = username(data)
    with db() as c:
        user = c.execute('select * from users where username=?', (name,)).fetchone()
        fallback = f"pbkdf2_sha256${ITERATIONS}$" + '0' * 32 + '$' + '0' * 64
        valid = matches(data.get('password'), user['password_hash'] if user else fallback)
        if not valid or not user or not user['enabled']:
            return JSONResponse({'error': '用户名或密码不正确，或账号已停用'}, 401)
        t = now()
        if not c.execute("""update users set last_login=? where username=? and enabled=1
                            and password_hash=?""", (t, name, user['password_hash'])).rowcount:
            raise ValueError('账号已更新，请重新登录')
        token = secrets.token_urlsafe(32)
        c.execute('delete from sessions where expires<=? or digest=?',
                  (t, digest(request.cookies.get(COOKIE, ''))))
        c.execute('insert into sessions values(?,?,?)', (digest(token), name, t + LIFETIME))
        audit(c, '登录', name)
    key, started = attempt
    with _lock:
        if started in _failures.get(key, ()):
            _failures[key].remove(started)
    response.set_cookie(COOKIE, token, max_age=LIFETIME, httponly=True, secure=HTTPS, samesite='lax')
    return dict(user=dict(public(user), lastLogin=t, theme=user['theme']))


def clear(response):
    response.delete_cookie(COOKIE, secure=HTTPS, httponly=True, samesite='lax')
    return {'ok': True}


@router.post('/auth/logout')
def logout(request: Request, response: Response):
    with db() as c:
        c.execute('delete from sessions where digest=?', (digest(request.cookies[COOKIE]),))
        audit(c, '退出登录', request.state.user['username'])
    return clear(response)


@router.post('/auth/password')
def change_password(request: Request, response: Response, data: dict):
    if not check_attempts(request):
        return throttled()
    with db() as c:
        user = session(c, request)
        old, new = data.get('currentPassword'), data.get('password')
        if not user or not matches(old, user['password_hash']):
            raise ValueError('当前密码不正确')
        if old == new:
            raise ValueError('新密码需与当前密码不同')
        encoded = password_hash(new)
        name = user['username']
        if not c.execute("""update users set password_hash=?,must_change=0 where username=?
                            and password_hash=? and enabled=1 and exists(
                            select 1 from sessions where digest=? and expires>?)""",
                         (encoded, name, user['password_hash'], digest(request.cookies[COOKIE]), now())).rowcount:
            raise ValueError('账号已更新，请重新登录')
        c.execute('delete from sessions where username=?', (name,))
        audit(c, '修改密码', name)
    return clear(response)


@router.get('/users')
def users():
    with db() as c:
        return [public(row) for row in rows(c, 'select * from users order by username=? desc, created desc, username', ADMIN)]


@router.post('/users')
def create(data: dict):
    name = username(data)
    if name in (ADMIN, LEGACY_ADMIN) or data.get('admin') or data.get('role'):
        raise ValueError(f'仅支持新增普通用户，{ADMIN} 和 {LEGACY_ADMIN} 为保留账号')
    encoded = password_hash(data.get('password'))
    with db() as c:
        try:
            c.execute('insert into users(username,password_hash,must_change,created) values(?,?,1,?)',
                      (name, encoded, now()))
        except sqlite3.IntegrityError:
            raise ValueError('用户名已存在') from None
        audit(c, '新增用户', f'{ADMIN} → {name}')
    return {'ok': True}


@router.post('/users/{action}')
def manage(action: str, data: dict):
    name = username(data)
    if name == ADMIN:
        raise ValueError('不能停用或重置管理员，请使用修改密码')
    with db() as c:
        if action == 'reset':
            encoded = password_hash(data.get('password'))
            changed = c.execute('update users set password_hash=?,must_change=1 where username=?', (encoded, name))
            label = '重置密码'
        elif action == 'status' and type(data.get('enabled')) is bool:
            changed = c.execute('update users set enabled=? where username=?', (data['enabled'], name))
            label = '启用用户' if data['enabled'] else '停用用户'
        else:
            raise ValueError('无效的用户操作')
        if not changed.rowcount:
            raise ValueError('用户不存在')
        c.execute('delete from sessions where username=?', (name,))
        audit(c, label, f'{ADMIN} → {name}')
    return {'ok': True}


if __name__ == '__main__':
    password = getpass.getpass(f'设置 {ADMIN} 管理员密码（{MIN_PASSWORD} 至 {MAX_PASSWORD} 个字符） ') if sys.stdin.isatty() else sys.stdin.readline().rstrip('\n')
    if sys.stdin.isatty() and password != getpass.getpass('再次输入密码 '):
        sys.exit('两次密码输入不一致')
    try:
        bootstrap(password)
    except ValueError as exc:
        sys.exit(str(exc))
    print(f'{ADMIN} 管理员已初始化')

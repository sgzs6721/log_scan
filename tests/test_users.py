"""Exercise the HTTP middleware and routes against an isolated SQLite database."""
import asyncio
import json
import os
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


class Accounts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        with patch.dict(os.environ, LOGSCAN_DATA=tmp.name):
            from backend import api, auth, store
        self.api, self.auth, self.store = api, auth, store
        for target, key, value in [(store, 'HOME', Path(tmp.name)), (auth, '_failures', {}),
                                   (auth, 'HTTPS', False), (auth, 'COOKIE', 'logscan_session')]:
            change = patch.object(target, key, value)
            change.start()
            self.addCleanup(change.stop)
        store.init()
        self.password = secrets.token_urlsafe(18)
        self.initial = secrets.token_urlsafe(18)
        self.new = secrets.token_urlsafe(18)
        auth.bootstrap(self.password)

    def request(self, path, data=None, cookie='', expected=200, marker='1'):
        async def call():
            sent = []
            body = json.dumps(data).encode() if data is not None else b''
            headers = {'host': '127.0.0.1', 'x-logscan': marker, 'cookie': cookie,
                       'content-type': 'application/json'}
            scope = dict(type='http', asgi={'version':'3.0','spec_version':'2.4'},
                         scheme='http', path='/api/'+path, query_string=b'',
                         method='GET' if data is None else 'POST',
                         headers=[(k.encode(),v.encode()) for k,v in headers.items()])
            async def receive():
                return dict(type='http.request',body=body,more_body=False)
            async def send(event):
                sent.append(event)
            await self.api.app(scope, receive, send)
            self.assertEqual(sent[0]['status'], expected, path)
            content = b''.join(e.get('body', b'') for e in sent[1:])
            self.assertNotIn(b'password_hash', content)
            for password in (self.initial, self.password, self.new):
                self.assertNotIn(password.encode(), content)
            self.cookie = dict(sent[0]['headers']).get(b'set-cookie',b'').decode()
            return json.loads(content)
        return asyncio.run(call())

    def login(self, name, password, expected=200, marker='1'):
        self.request('auth/login', dict(username=name, password=password), expected=expected, marker=marker)
        return self.cookie.split(';')[0]

    def create(self):
        admin = self.login('admin', self.password)
        self.request('users', dict(username='Alice', password=self.initial), admin)
        return admin, self.login('alice', self.initial)

    def test_admin_rename_preserves_session_and_preferences(self):
        admin, member = self.create()
        self.request('auth/theme', {'theme':'light'}, admin)
        with self.store.db() as c:
            c.execute("update users set username='logscan' where username='admin'")
            c.execute("update sessions set username='logscan' where username='admin'")
            original = dict(c.execute("select * from users where username='logscan'").fetchone())
        self.auth.init_accounts()
        self.auth.init_accounts()
        user = self.request('auth/session', cookie=admin)['user']
        self.assertEqual((user['username'],user['theme'],user['admin']), ('admin','light',True))
        self.assertEqual(self.request('auth/session', cookie=member)['user']['username'],'alice')
        self.assertEqual(len(self.request('users', cookie=admin)), 2)
        with self.store.db() as c:
            migrated = dict(c.execute("select * from users where username='admin'").fetchone())
            self.assertTrue(migrated == dict(original, username='admin'))
            self.assertEqual(c.execute("select count(*) from audit where action='管理员改名'").fetchone()[0],1)
        self.login('logscan',self.password,401)
        self.login('admin',self.password)

    def test_admin_name_conflict_rolls_back(self):
        self.create()
        with self.store.db() as c:
            c.execute("update users set username='logscan' where username='alice'")
            c.execute("update sessions set username='logscan' where username='alice'")
            before = [tuple(r) for r in c.execute("select * from users order by username")]
        with self.assertRaisesRegex(RuntimeError, 'admin 账号已存在'):
            self.auth.init_accounts()
        with self.store.db() as c:
            self.assertTrue(before == [tuple(r) for r in c.execute("select * from users order by username")])
            self.assertEqual(c.execute("select count(*) from sessions where username='logscan'").fetchone()[0],1)

    def test_admin_and_authorization(self):
        for path in ['state','users','issue/abc']:
            self.request(path, expected=401)
        self.request('config/save', {}, expected=401)
        self.request('auth/session', marker='', expected=403)
        admin, member = self.create()
        self.assertEqual([x['username'] for x in self.request('users',cookie=admin)], ['admin','alice'])
        for name in ['alice','ADMIN','LOGSCAN','a/b','a']:
            self.request('users', dict(username=name,password=self.initial), admin,400)
        self.request('users', dict(username='bob',password=self.initial,admin=True),admin,400)
        self.request('users', dict(username='bob',password='short'),admin,400)
        for path in ['users/status','users/reset']:
            self.request(path,dict(username='AdMiN',enabled=False,password=self.new),admin,400)
        self.request('state', cookie=member, expected=403)
        self.request('auth/password',dict(currentPassword=self.new,password=self.initial),member,400)
        self.request('auth/password',dict(currentPassword=self.initial,password=self.initial),member,400)
        self.request('auth/password',dict(currentPassword=self.initial,password=self.new),member)
        self.request('state',cookie=member,expected=401)
        self.login('alice',self.initial,401)
        member = self.login('Alice', self.new)
        for path in ['users','users/status','users/reset','scan','sync','remove','config/save',
                     'config/probe','issue/abc/update','issue/abc/diagnose','issue/abc/submit']:
            self.request(path,{},member,403)
        self.request('users',cookie=member,expected=403)
        with self.store.db() as c:
            self.store.save(c, 'provider', 'provider', dict(name='private-provider'))
            self.store.save(c, 'example', 'project', dict(name='project',remote='private-project'))
        state = self.request('state',cookie=member)
        self.assertNotIn('private-',json.dumps(state))
        self.assertTrue({'audit','tasks','dsh','local'}.isdisjoint(state))

    def test_revocation_reset_and_disabled(self):
        admin, member = self.create()
        self.request('users/reset',dict(username='alice',password=self.new),admin)
        self.request('state',cookie=member,expected=401)
        self.login('alice',self.initial,401)
        member = self.login('alice',self.new)
        self.assertTrue(self.request('auth/session',cookie=member)['user']['mustChange'])
        self.request('users/status',dict(username='alice',enabled=False),admin)
        self.login('alice',self.new,401)
        self.request('users/status',dict(username='alice',enabled=True),admin)
        self.request('state',cookie=member,expected=401)
        member = self.login('alice',self.new)
        self.request('auth/logout',{},member)
        self.request('auth/password',{},member,401)
        other = self.login('admin',self.password)
        self.request('auth/password',dict(currentPassword=self.password,password=self.new),admin)
        self.request('state',cookie=other,expected=401)
        self.request('state',cookie=admin,expected=401)
        with self.assertRaises(ValueError):
            self.auth.bootstrap(self.password)
        self.login('admin', self.password,401)
        self.login('admin', self.new)
        with self.store.db() as c:
            for table in ['users','sessions','audit']:
                records = str(self.store.rows(c, 'select * from '+table))
                for raw in [self.initial,self.new,self.password,self.cookie.split(';')[0].split('=')[1]]:
                    self.assertNotIn(raw, records)

    def test_https_expiry_and_throttling(self):
        for i in range(11):
            self.login('admin','bad',401 if i<10 else 429)
        self.auth._failures.clear()
        self.auth.HTTPS = True
        admin = self.login('admin',self.password,marker='v2-1')
        for flag in ['HttpOnly','Secure','SameSite=lax']:
            self.assertIn(flag,self.cookie)
        self.request('state',cookie=admin,marker='v2-1')
        with self.store.db() as c:
            c.execute('update sessions set expires=0')
        self.request('state',cookie=admin,expected=401,marker='v2-1')

    def test_theme_migration_preserves_active_sessions(self):
        admin = self.login('admin', self.password)
        with self.store.db() as c:
            c.execute('alter table users drop column theme')
        self.auth.init_accounts()
        def preference(cookie):
            return self.request('auth/session', cookie=cookie)['user']['theme']
        self.assertEqual(preference(admin), 'dark')
        self.request('auth/theme', {'theme':'light'}, admin)
        self.auth.init_accounts()
        self.assertEqual(preference(admin), 'light')
        second = self.login('admin', self.password)
        self.assertEqual(preference(second), 'light')
        self.request('auth/theme', {'theme':'dark'}, second)
        self.assertEqual(preference(admin), 'dark')

    def test_member_theme_is_private_and_scoped(self):
        self.request('auth/theme', {'theme':'light'}, expected=401)
        admin, member = self.create()
        self.request('auth/password',dict(currentPassword=self.initial,password=self.new),member)
        member = self.login('alice',self.new)
        for data in [{}, {'theme':'auto'}, {'theme':True}, {'theme':'light','username':'admin'}]:
            self.request('auth/theme', data, member, 400)
        self.request('auth/theme', {'theme':'light'}, member)
        self.assertEqual(self.request('auth/session',cookie=admin)['user']['theme'], 'dark')
        self.assertTrue(all('theme' not in u for u in self.request('users',cookie=admin)))
        self.request('auth/logout',{},member)
        self.request('auth/theme', {'theme':'dark'}, member, 401)
        self.assertEqual(self.request('auth/session',cookie=self.login('alice',self.new))['user']['theme'], 'light')

    def test_eight_character_password_boundary(self):
        admin = self.login('admin',self.password)
        for bad in ['1234567', ' '*8, 'x'*129]:
            self.request('users',dict(username='test',password=bad),admin,400)
        self.request('users',dict(username='test',password='eight001'),admin)
        user = self.login('test','eight001')
        self.request('auth/password',dict(currentPassword='eight001',password='seven01'),user,400)
        self.request('auth/password',dict(currentPassword='eight001',password='eight002'),user)
        self.login('test','eight002')
        self.request('users/reset',dict(username='test',password='seven01'),admin,400)
        self.request('users/reset',dict(username='test',password='eight003'),admin)
        self.login('test','eight003')
        self.request('auth/password',dict(currentPassword=self.password,password='eight004'),admin)
        self.login('admin','eight004')

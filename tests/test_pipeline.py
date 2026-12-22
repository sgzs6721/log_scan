import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

temp=tempfile.TemporaryDirectory()
os.environ['LOGSCAN_DATA']=temp.name
os.environ.pop('LOGSCAN_ROOT',None)
from backend import api, integrations
from backend.scan import scan, mask
from backend.store import db, init, save, LOCAL, config, pack, now, rows


class Pipeline(unittest.TestCase):
    def setUp(self):
        init()
        with db() as c:
            for name in ['config','issues','events','scans','analysis','tasks','positions']:
                c.execute('delete from '+name)
            save(c,'local','server',dict(name='local'))
        self.folder=Path(tempfile.mkdtemp(dir=LOCAL))
        self.file=self.folder/'backend.log'
        self.file.write_text('2026-01-01 08:09:00 INFO started\n2026-01-02 10:00:00 ERROR 支付失败 token=secret\n    at foo.bar\n')
        self.pid=self.create('project',name='test',remote='p')
        self.provider=self.create('provider',name='ai',model='m',secret='sk-do-not-return',url='https://example.org/v1')
        self.sid=self.create('source',name='test',project=self.pid,server='local',path=str(self.folder),pattern='backend.*',mode='glob',repos=['r'],provider=self.provider)

    def create(self,kind,**opts):
        return api.configure('save',dict(kind=kind,**opts))['id']

    def test_ai_concurrency_settings(self):
        with patch.dict(os.environ, LOGSCAN_DSH_CONCURRENCY='', LOGSCAN_DIRECT_CONCURRENCY=''):
            self.assertEqual(integrations.concurrency_limits(), {'shared': 2})
            os.environ['LOGSCAN_DSH_CONCURRENCY'] = '4'
            self.assertEqual(integrations.concurrency_limits(), {'dsh': 4, 'direct': 2})
            os.environ['LOGSCAN_DIRECT_CONCURRENCY'] = '3'
            self.assertEqual(integrations.concurrency_limits(), {'dsh': 4, 'direct': 3})
            for bad in ('0', '9', '1.5', 'bad'):
                os.environ['LOGSCAN_DSH_CONCURRENCY'] = bad
                with self.assertRaises(ValueError):
                    integrations.concurrency_limits()
        self.assertEqual(api.state()['aiLimits'], integrations.AI_LIMITS)

    def test_ai_concurrency_is_independent_and_recovers_after_failure(self):
        slots = {k: threading.BoundedSemaphore(n) for k, n in [('direct', 2), ('dsh', 4)]}
        ready = threading.Barrier(7, timeout=5)
        release = threading.Event()

        def hold(provider, prompt):
            if prompt == 'hold':
                ready.wait()
                release.wait(5)
            if prompt == 'fail':
                raise ValueError('provider offline')
            return provider['engine']

        with patch.object(integrations, '_slots', slots), patch.object(integrations, '_invoke', hold):
            with ThreadPoolExecutor(max_workers=8) as pool:
                active = [pool.submit(integrations.ask, {'engine': e}, 'hold')
                          for e in ['dsh'] * 4 + ['direct'] * 2]
                try:
                    ready.wait()
                    extra = [pool.submit(integrations.ask, {'engine': e}, 'fail') for e in slots]
                    for future in extra:
                        with self.assertRaises(TimeoutError):
                            future.result(timeout=0.1)
                finally:
                    release.set()
                for future in active:
                    future.result(timeout=2)
                for future in extra:
                    with self.assertRaisesRegex(ValueError, 'offline'):
                        future.result(timeout=2)
            for k, n in [('direct', 2), ('dsh', 4)]:
                for _ in range(n):
                    self.assertTrue(slots[k].acquire(blocking=False))

    def test_incremental_utf8_partial_and_stack(self):
        r=scan(self.sid)
        self.assertEqual((r['lines'],r['added']),(3,1))
        with self.file.open('ab') as f:
            f.write(b'WARN half')
        self.assertEqual(scan(self.sid)['lines'],0)
        with self.file.open('ab') as f:
            f.write(' 完成\n'.encode())
        self.assertEqual(scan(self.sid)['added'],1)
        self.assertEqual(scan(self.sid)['added'],0)
        event=api.detail(r['issues'][0])['events'][0]
        self.assertNotIn('secret',event['sample'])
        self.assertIn('at foo.bar',event['sample'])
        self.assertEqual(event['offset'],len('2026-01-01 08:09:00 INFO started\n'.encode()))

    def test_date_cursors_are_independent_and_idempotent(self):
        self.assertEqual(scan(self.sid,'2026-01-01')['hits'],0)
        self.assertEqual(scan(self.sid,'2026-01-02')['added'],1)
        self.assertEqual(scan(self.sid,'2026-01-02')['lines'],0)
        self.assertEqual(scan(self.sid)['added'],0)
        self.assertEqual(scan(self.sid)['lines'],0)

    def test_rotation_and_copytruncate(self):
        scan(self.sid)
        self.file.rename(self.folder/'backend.1')
        self.file.write_text('ERROR rotated\n')
        self.assertEqual(scan(self.sid)['lines'],1)
        self.file.write_text('ERROR a different longer message\n')
        self.assertEqual(scan(self.sid)['added'],1)
        self.assertIn('截断或改写',api.state(demoMode=False)['scans'][0]['files'])

    def test_failed_read_leaves_checkpoint(self):
        scan(self.sid)
        with patch('backend.scan.fetch',side_effect=OSError('offline')):
            with self.assertRaises(ValueError):
                scan(self.sid)
        self.assertEqual(api.state(demoMode=False)['scans'][0]['state'],'失败')
        self.assertEqual(scan(self.sid)['lines'],0)

    def test_limit_and_regex(self):
        self.file.write_text('WARN '+'a'*800+'\nERROR '+'b'*700+'\n')
        with db() as c:
            src=config(c,self.sid)
        api.configure('save',dict(src,mode='regex',pattern=r'backend[.]log'))
        first=scan(self.sid,limit=1)
        self.assertTrue(first['more'])
        self.assertEqual(first['lines'],1)
        self.assertEqual(scan(self.sid,limit=1)['lines'],1)

    def test_symlink_and_root(self):
        self.file.unlink()
        self.file.symlink_to('/etc/hosts')
        with self.assertRaises(ValueError):
            scan(self.sid)
        out=self.create('source',name='bad',path='/',pattern='test',server='local',project=self.pid)
        with self.assertRaises(ValueError):
            scan(out)

    def test_frontend_and_nginx(self):
        self.file.write_text('{"level":"error","message":"TypeError: data is undefined","password":"notvisible"}\n'
            '127.0.0.1 - - [12/Jan/2026:06:59:12 +0800] "GET /api?auth=hidden HTTP/1.1" 502 22\n')
        result=scan(self.sid)
        self.assertEqual(result['added'],2)
        for i in result['issues']:
            self.assertNotIn('notvisible',pack(api.detail(i)))
            self.assertNotIn('hidden',pack(api.detail(i)))
        self.assertNotIn('abcd',mask('Authorization: Bearer abcd'))

    def test_credentials_hidden_and_url_change_protected(self):
        view=api.state(demoMode=False)
        self.assertNotIn('sk-do-not-return',pack(view))
        v=next(v for v in view['configs'] if v['id']==self.provider)
        with self.assertRaises(ValueError):
            api.configure('save',dict(v,url='https://example.net'))
        with db() as c:
            self.assertNotIn(b'sk-do-not-return',c.execute('select secret from config where id=?',(self.provider,)).fetchone()[0])

    def test_auto_analysis_dedup_reopen(self):
        with db() as c:
            src=config(c,self.sid)
        api.configure('save',dict(src,auto=True,interval=1))
        with patch('backend.integrations.ask',return_value='模拟结果') as ask:
            api.tick()
            with db() as c:
                iid=rows(c,'select id from issues')[0]['id']
            api.change(iid,'update',{'status':'已解决'})
            with self.file.open('a') as f:
                f.write('2026-01-02 10:00:01 ERROR 支付失败 token=secret\n')
            api.collect(self.sid)
            self.assertEqual(ask.call_count,1)
            self.assertEqual(api.detail(iid)['issue']['status'],'待处理')

    def test_dsh_contract(self):
        fake=self.folder/'dsh'
        fake.write_text("""#!/usr/bin/env python3
import sys,os,json
assert 'read-only' in sys.argv
p=open(sys.argv[sys.argv.index('--patch')+1]).read()
assert os.environ['LOGSCAN_AI_KEY'] not in p
assert json.loads(p)[1]['config']['model']=='m'
assert 'test' in sys.stdin.read()
print('answer')
""")
        fake.chmod(0o700)
        with db() as c:
            p=config(c,self.provider,private=True)
        with patch.dict(os.environ,LOGSCAN_DSH_BIN=str(fake)):
            self.assertIn('answer',integrations.ask(dict(p,engine='dsh'),'test'))

    def test_ssh_transport_keeps_paths_out_of_shell(self):
        import subprocess
        import sys
        import shlex
        from backend.scan import fetch
        with db() as c:
            source=config(c,self.sid)
        special=self.folder/"log ; echo test"
        special.mkdir()
        (special/'backend.log').write_text('ERROR test\n')
        source['path']=str(special)
        run=subprocess.run
        def transport(cmd,**kwargs):
            self.assertIn('-oStrictHostKeyChecking=yes',cmd)
            self.assertNotIn(str(special),cmd[-1])
            script=shlex.split(cmd[-1])
            self.assertEqual(script[:3],['python3','-I','-c'])
            return run([sys.executable,*script[1:]],**kwargs)
        with patch('backend.scan.subprocess.run',side_effect=transport):
            files=fetch(source,dict(id='s',host='test',port=22,user='reader'),{},1024)
        self.assertEqual(files[0]['end'],11)

    def test_timeout_blocks_duplicate_remote_task(self):
        self.create('auto',username='test',secret='pwd',url='https://example.org')
        iid=scan(self.sid)['issues'][0]
        with patch('backend.integrations.ask',return_value='diagnosis'):
            integrations.diagnose(iid)
        v=api.change(iid,'preview',{})
        with patch('backend.integrations.request',side_effect=['auth',ValueError('timeout')]):
            with self.assertRaisesRegex(ValueError,'需核对'):
                integrations.submit(iid,v)
            with self.assertRaisesRegex(ValueError,'已有任务'):
                integrations.submit(iid,v)

    def test_autodev_preview_submit_and_deployment(self):
        self.create('auto',username='reader',url='https://auto.example.org',secret='abc')
        iid=scan(self.sid)['issues'][0]
        with patch('backend.integrations.request',return_value={'choices':[{'message':{'content':'修复建议'}}]}):
            integrations.diagnose(iid)
        v={'deploy':'version1'}
        v.update(api.change(iid,'preview',v))
        body=v['preview']
        self.assertEqual(body['repositoryIds'],['r'])
        self.assertEqual(body['execution'],dict(useAgent=True,verify=True,completion='confirm',newBranch=True,autoDeploy=True,deploymentVersion='version1'))
        with self.assertRaises(ValueError):
            integrations.submit(iid,dict(v,agent=False))
        with patch('backend.integrations.request',side_effect=['cookie',{'id':'task','status':'queued'},'cookie',
            dict(body,status='success',deploymentNo='D1'),dict(progress=100,status='success')]):
            t=integrations.submit(iid,v)
            with self.assertRaises(ValueError):
                integrations.submit(iid,v)
            integrations.sync_task(t['id'])
        self.assertIn('100',api.state(demoMode=False)['tasks'][0]['deployment'])

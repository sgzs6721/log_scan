import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import api, automation, backfill, evidence, orbit_context, store
from backend.scan import scan
from backend.store import db, pack
from ops import orbit_context as exporter

T=1736472610
URL='/api/tasks/00000000-1111-4222-8333-444444444444/deployment'


def pair(rid='request-test',pid=100,t=T,url=URL,code=502,method='GET',**extras):
    common=dict(reqId=rid,pid=pid,hostname='fixture',level=30)
    return [dict(common,time=t*1000+123,req=dict(method=method,url=url+'?access_token=hidden'),msg='incoming request'),
            dict(common,time=t*1000+135,res=dict(statusCode=code),msg='request completed',responseTime=12.343,**extras)]


class Evidence(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name)
        for p in [patch.object(store,'HOME',self.dir),patch.dict(os.environ,LOGSCAN_ROOT=tmp.name)]:
            p.start()
            self.addCleanup(p.stop)
        store.init()
        with db() as c:
            store.save(c,'local','server',dict(name='local'))
        self.project=self.new('project',name='app',remote='p')
        self.provider=self.new('provider',name='mock',model='m',secret='sk-mock-secret',url='https://fixture.invalid')
        self.src=self.source('app.log','后端')
        self.path=self.dir/'app.log'

    def new(self,kind,**opts):
        return api.configure('save',dict(kind=kind,**opts))['id']

    def source(self,name,side,project=None):
        return self.new('source',name=name,project=project or self.project,server='local',
                        path=str(self.dir),pattern=name,side=side,provider=self.provider,repos=['r'])

    def append(self,lines,name='app.log'):
        with (self.dir/name).open('a') as out:
            for line in lines:
                out.write((line if isinstance(line,str) else pack(line))+'\n')

    def test_interleaved_cross_batch_restart_and_recovery(self):
        a,b=pair()
        x,y=pair(pid=2,url='/other')
        self.append([a,x])
        self.assertEqual(scan(self.src)['added'],0)
        store.init()
        self.append([y,b,*pair('req-new',url=URL.replace('0000','9999'),code=200,t=T+2)])
        r=scan(self.src)
        self.assertEqual(r['added'],2)
        infos=[api.detail(i) for i in r['issues']]
        info=next(i for i in infos if i['issue']['title']=='HTTP 502 GET /api/tasks/:id/deployment')
        self.assertNotIn('successAfter',info['events'][0])
        self.assertNotIn('/other',pack(info))
        self.append(pair('next',code=200,t=T+16))
        scan(self.src)
        event=api.detail(info['issue']['id'])['events'][0]
        self.assertEqual(event['successAfter'],16)
        self.assertEqual(event['request']['duration'],12.34)
        self.assertNotIn('hidden',pack(event))
        self.assertEqual(scan(self.src,'2025-01-10')['added'],0)
        with patch('backend.integrations.ask',return_value='checked') as ask:
            api.change(info['issue']['id'],'diagnose',{})
        self.assertIn('successAfter',ask.call_args.args[1])
        self.assertIn('incoming request',ask.call_args.args[1])
        self.new('auto',url='https://fixture.invalid',username='test',secret='test')
        preview=api.change(info['issue']['id'],'preview',{})['preview']['description']
        self.assertIn('successAfter',preview)
        self.assertNotIn('hidden',preview)

    def test_grouping_preserves_method_error_route_version_and_status(self):
        for n,(url,code,method,err) in enumerate([
            ('/v1/foo/123',502,'GET','A'),('/v1/foo/234',502,'GET','A'),
            ('/v1/foo/123',502,'GET','B'),('/v1/foo/123',503,'GET','A'),
            ('/v1/foo/123',502,'POST','A'),('/v2/foo/123',502,'GET','A')]):
            self.append(pair(str(n),url=url,code=code,method=method,error=dict(code=err)))
        r=scan(self.src)
        self.assertEqual((r['added'],len(r['issues'])),(6,5))
        with db() as c:
            self.assertEqual(c.execute('select max(amount) from issues').fetchone()[0],2)

    def test_trace_project_isolation_stack_and_late_gateway(self):
        self.append(['2025-01-10 09:30:09 INFO traceId=abc fetching',
                     '2025-01-10 09:30:10 ERROR traceId=abc java.io.IOException: fail'])
        iid=scan(self.src)['issues'][0]
        self.append(['   at demo.Foo.main(Foo.java:42)','Caused by: TimeoutException token=hidden'])
        self.assertEqual(scan(self.src)['added'],0)
        for name,project in [('private',self.new('project',name='other',remote='another')),('public',self.project)]:
            sid=self.source(name,'前端',project)
            self.append([dict(time=T,trace_id='abc',msg=name,level='INFO')],name)
            scan(sid)
        gateway=self.source('access.log','网关')
        self.append(['127.0.0.1 - - [10/Jan/2025:09:30:10 +0800] "GET /api?key=hidden HTTP/1.1" 503 33'],'access.log')
        scan(gateway)
        change=self.source('service.log','系统')
        self.append(['2025/01/10 09:30:09 systemd[1]: Stopping test.service'],'service.log')
        scan(change)
        deploy=self.source('deploy.log','部署')
        self.append(['2025-01-10 09:30:00 publishing DP-20250110-093000-TEST'],'deploy.log')
        scan(deploy)
        body=pack(api.detail(iid))
        for word in ('同一链路','public','同期网关','503','同期变更','test.service','DP-20250110','Foo.main','Caused by'):
            self.assertIn(word,body)
        for word in ('hidden','private'):
            self.assertNotIn(word,body)

    def test_no_secret_in_nested_context_or_ai_and_transient_not_dispatched(self):
        self.new('auto',url='https://fixture.invalid',username='test',secret='test')
        with db() as c:
            src=store.config(c,self.src)
        api.configure('save',dict(src,triage=True,fix=True))
        self.append([*pair(headers={'Authorization':'hidden'},body={'card':'hidden'},message='failed password=hidden'),
                     *pair('ok',code=200,t=T+15)])
        r=scan(self.src)
        answer=dict(findings=[dict(line=2,severity='ERROR',title='broken',cause='x',fix='y',test='z',repair=True)])
        with patch('backend.integrations.ask',return_value=pack(answer)) as ask:
            self.assertTrue(automation.work('screen'))
        prompt=ask.call_args.args[1]
        self.assertIn('successAfter',prompt)
        info=api.detail(r['issues'][0])
        self.assertIn('未自动派单',info['history'][0]['result'])
        with db() as c:
            self.assertEqual(c.execute('select count(*) from tasks').fetchone()[0],0)
            saved=pack(c.execute('select body from signals').fetchall()[0][0])
        self.assertNotIn('hidden',prompt+pack(info)+saved)

    def test_rebuild_preserves_cursors_notes_and_task_identity(self):
        self.append(pair())
        iid=scan(self.src)['issues'][0]
        with db() as c:
            c.execute('delete from signals')
            c.execute('delete from event_context')
            c.execute("update issues set id='legacy',title='HTTP 502 request completed',note='keep',status='处理中'")
            c.execute("update events set issue='legacy'")
            c.execute("insert into tasks(issue,state) values('legacy','testing')")
            before=store.rows(c,'select * from positions')
        self.assertEqual(backfill.rebuild(self.src)['renamed'],1)
        self.assertEqual(backfill.rebuild(self.src)['renamed'],0)
        self.assertIn('/api/tasks/:id',api.detail('legacy')['issue']['title'])
        with db() as c:
            self.assertEqual(before,store.rows(c,'select * from positions'))
            self.assertEqual(c.execute('select issue from tasks').fetchone()[0],'legacy')
        self.append(pair('new',t=T+7))
        self.assertEqual(scan(self.src)['issues'],['legacy'])
        info=api.detail('legacy')['issue']
        self.assertEqual((info['amount'],info['note'],info['status']),(2,'keep','处理中'))

    def test_same_second_restart_preserves_journal_order(self):
        transitions=[[T,code,'',0] for code in ('Stopping','Stopped','Starting')]
        self.assertEqual(exporter.snapshot([],[],transitions),transitions)

    def test_scoped_orbit_export_no_raw_text(self):
        url='/api/open/projects/demo-project/deployments/DP-20250110-093000-TEST'
        self.append([f'hidden [10/Jan/2025:09:30:10 +0800] "GET {url} HTTP/1.1" 503 25',
                     f'hidden [10/Jan/2025:09:30:26 +0800] "GET {url} HTTP/1.1" 200 25',
                     f'hidden [10/Jan/2025:09:30:10 +0800] "GET /other/{url} HTTP/1.1" 500 33'],'access')
        self.append([f'2025/01/10 09:30:10 connect() failed (111: Connection refused) request: "GET {url} HTTP/1.1", upstream: "http://127.0.0.1:1234/{url}"'],'err')
        data=exporter.snapshot(exporter.gateway(self.dir/'access',False,'demo-project',1234),exporter.gateway(self.dir/'err',True,'demo-project',1234),
                               [[T-1,'Stopping','',0],[T+7,'Started','',0]])
        self.assertEqual(len(data),5)
        self.assertNotIn('hidden',pack(data))
        path=self.dir/'context.json'
        path.write_text(pack(data))
        self.append(pair())
        iid=scan(self.src)['issues'][0]
        self.assertNotIn('同期网关',pack(api.detail(iid)))
        with patch.dict(os.environ,LOGSCAN_ORBIT_SOURCE=self.src),patch.object(orbit_context,'SNAPSHOT',path):
            body=pack(api.detail(iid))
        for word in ('同期网关','503','Connection refused','启动完成','DP-20250110'):
            self.assertIn(word,body)

    def test_date_replay_does_not_duplicate_stack(self):
        self.append(['2025-01-10 09:30:09 ERROR failed','    at Foo.bar'])
        iid=scan(self.src)['issues'][0]
        self.assertEqual(scan(self.src,'2025-01-10')['added'],0)
        self.assertEqual(api.detail(iid)['events'][0]['sample'].count('Foo.bar'),1)

    def test_limit_and_plain_context(self):
        self.append(['INFO prior token=hidden','ERROR broken','INFO next'])
        with patch.object(evidence,'MAX_SIGNALS',1):
            iid=scan(self.src)['issues'][0]
        with db() as c:
            self.assertEqual(c.execute('select count(*) from signals').fetchone()[0],1)
        info=pack(api.detail(iid))
        self.assertIn('prior',info)
        self.assertIn('INFO next',info)
        self.assertNotIn('hidden',info)

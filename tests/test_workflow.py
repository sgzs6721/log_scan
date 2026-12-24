import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from backend import api, automation, integrations, store
from backend.store import db, config, pack, now, rows


def decision(line=1, repair=True):
    return pack(dict(findings=[dict(line=line,severity='ERROR',repair=repair,title='扣费重复',
                                    cause='同一流水写入两次',fix='增加幂等校验',test='重复提交仅扣一次')]))


class Workflow(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        for p in [patch.object(store,'HOME',self.folder),patch.dict(os.environ, LOGSCAN_ROOT=tmp.name)]:
            p.start()
            self.addCleanup(p.stop)
        store.init()
        with db() as c:
            store.save(c,'local','server',dict(name='local'))
        self.project = self.create('project',name='校园',stack='Java',environment='预发',
                                   instructions='避免重复扣费',remote='target')
        self.provider = self.create('provider',name='test',url='https://fixture.invalid',model='reason',
                                    secret='model-secret')
        self.create('auto',secret='password',username='fake',url='https://auto.invalid')
        self.src = self.create('source',name='支付',project=self.project,server='local',path=tmp.name,
                               rules=[dict(pattern='app.log'),dict(pattern='error.log')], interval=7,
                               triage=True,fix=True,provider=self.provider,repos=['api'],instructions='核对流水',
                               watchMinutes=1)
        self.log = self.folder/'app.log'
        self.log.write_text('INFO charge twice id=123 password=topsecret\n')
        self.err = self.folder/'error.log'
        self.err.touch()

    def create(self,kind,**kwargs):
        return api.configure('save',dict(kind=kind,**kwargs))['id']

    def edit(self,**kwargs):
        with db() as c:
            s=config(c,self.src)
        api.configure('save',dict(s,**kwargs))

    def state(self):
        return api.state(demoMode=False)

    def screen(self,answer=None):
        with patch('backend.integrations.ask',return_value=answer or decision()) as ask:
            self.assertTrue(automation.work('screen'))
            message=ask.call_args.args[1]
        return message

    def task(self):
        return self.state()['tasks'][0]

    def dispatch(self):
        with patch('backend.integrations.request',side_effect=['cookie',dict(id='task1',status='queued')]) as req:
            self.assertTrue(automation.work('track'))
            return req.call_args.args[1]

    def test_api_key_only_project_queues_and_tracks_without_login(self):
        key='adv_'+'x'*43
        url='https://auto.invalid'
        self.create('auto',url=url,secret=key,authMode='key')
        self.edit(repos=[])
        self.assertNotIn(key,pack(self.state()))
        self.assertNotIn(key,integrations.mask('plain '+key))
        with db() as c:
            saved=config(c,'auto')
            self.assertNotIn(key.encode(),c.execute("select secret from config where id='auto'").fetchone()[0])
        with patch('backend.integrations.request',side_effect=[
                [dict(id='target',name='demo',repositories=[])],
                dict(activeAiSupplierId='a',suppliers=[],dshConfigured=True)]) as req:
            self.assertEqual(api.configure('probe',saved)['projects'][0]['id'],'target')
            self.assertEqual([call.args[0] for call in req.call_args_list],
                [url+'/api/external/projects?view=list',url+'/api/external/task-options'])
        api.collect(self.src)
        api.configure('save',saved)
        self.screen()
        body=json.loads(self.task()['payload'])
        self.assertEqual(body['projectId'],'target')
        self.assertNotIn('repositoryIds',body)
        self.assertIn(body['requestId'],body['title'])
        self.assertNotIn(key,pack(body))
        with patch('backend.integrations.request',return_value=dict(id='t123',status='queued')) as req:
            self.assertTrue(automation.work('track'))
            req.assert_called_once_with(url+'/api/external/tasks',body,{'Authorization':'Bearer '+key})
        with patch('backend.integrations.request',return_value=dict(body,status='testing')) as req:
            integrations.sync_task(self.task()['id'])
            req.assert_called_once_with(url+'/api/external/tasks/t123?view=page',None,{'Authorization':'Bearer '+key})
        self.assertEqual(self.task()['state'],'testing')

    def test_key_rotation_blocks_old_dispatch_and_does_not_reuse_password(self):
        url='https://auto.invalid'
        with self.assertRaises(ValueError):
            self.create('auto',url=url,authMode='key')
        self.create('auto',url=url,authMode='key',secret='adv_'+'a'*43)
        self.edit(repos=[])
        with self.assertRaises(ValueError):
            self.edit(deployVersion='v1')
        with self.assertRaises(ValueError):
            self.create('auto',url='https://elsewhere.invalid',authMode='key')
        with db() as c:
            project=config(c,self.project)
        with self.assertRaises(ValueError):
            api.configure('save',dict(project,remote='other'))
        api.collect(self.src)
        self.screen()
        self.create('auto',url=url,authMode='key',secret='adv_'+'b'*43)
        with patch('backend.integrations.request') as req:
            self.assertTrue(automation.work('track'))
            req.assert_not_called()
        self.assertEqual(self.task()['state'],'待提交')
        self.assertIn('目标已更改',self.task()['error'])

    def test_interval_uses_last_incremental_scan_and_can_change(self):
        api.tick()
        self.assertEqual(len(self.state()['scans']),1)
        self.assertEqual(api.collect(self.src,'2026-01-01')['queued'],0)
        with patch('backend.api.now',return_value=now()+350):
            api.tick()
            self.assertEqual(len(self.state()['scans']),2)
            self.edit(interval=5)
            api.tick()
            self.assertEqual(len(self.state()['scans']),3)
        self.edit(interval=0)
        with patch('backend.api.now',return_value=now()+86400):
            api.tick()
        self.assertEqual(len(self.state()['scans']),3)
        for opts in [dict(interval=-1),dict(interval=1441),dict(interval=0.5),dict(fix='yes'),dict(repos=[]),
                     dict(triage=False),dict(provider=''),dict(instructions='x'*2001)]:
            with self.assertRaises(ValueError):
                self.edit(**opts)

    def test_transactional_cursor_restart_retry_and_non_keyword_problem(self):
        with patch('backend.scan.enqueue',side_effect=RuntimeError('storage full')):
            with self.assertRaises(ValueError):
                api.collect(self.src)
        with db() as c:
            self.assertFalse(rows(c,'select * from positions'))
        self.assertEqual(api.collect(self.src)['queued'],1)
        with db() as c:
            blob=c.execute('select data from batches').fetchone()[0]
            self.assertNotIn(b'charge',blob)
            self.assertNotIn('topsecret',store.vault.decrypt(blob).decode())
            c.execute("update batches set state='筛选中'")
        store.init()
        self.screen('not json')
        self.assertEqual(self.state()['batches'][0]['state'],'重试中')
        self.assertFalse(automation.work('screen'))
        self.assertEqual(api.collect(self.src)['lines'],0)
        api.retry(dict(source=self.src))
        prompt=self.screen()
        for value in ('支付','预发','校园','Java','核对流水','避免重复扣费','INFO charge twice','app.log'):
            self.assertIn(value,prompt)
        self.assertNotIn('topsecret',prompt)
        self.assertEqual(self.state()['issues'][0]['amount'],1)
        self.assertEqual(self.task()['state'],'待提交')
        body=self.dispatch()
        self.assertEqual(body['repositoryIds'],['api'])
        self.assertEqual(body['projectId'],'target')
        self.assertEqual(body['execution'],dict(verify=True,completion='confirm',newBranch=True,useAgent=True))
        for word in ['幂等校验','重复提交仅扣一次','app.log','charge twice']:
            self.assertIn(word,body['description'])
        self.assertNotIn('topsecret',body['description'])
        self.assertEqual(self.task()['state'],'queued')
        with db() as c:
            self.assertIsNone(c.execute('select data from batches').fetchone()[0])

    def test_filter_ignored_rollback_and_context(self):
        self.log.write_text('INFO start\nERROR bad password=private\n    at com.example.Charge\nINFO end\n')
        r=api.collect(self.src)
        self.assertEqual(len(r['issues']),1)
        self.screen(decision(2,False))
        self.assertFalse(self.state()['tasks'])
        self.assertEqual(api.detail(r['issues'][0])['issue']['amount'],1)
        api.change(r['issues'][0],'update',dict(status='处理中',note='已核对日志'))
        api.change(r['issues'][0],'update',dict(status='已忽略'))
        self.err.write_text('ERROR bad password=private\n')
        api.collect(self.src)
        issue = api.detail(r['issues'][0])['issue']
        self.assertEqual((issue['status'],issue['note']),('已忽略','已核对日志'))
        self.screen()
        self.assertFalse(self.state()['tasks'])
        self.assertFalse(automation.work('track'))

    def test_no_implicit_permission_to_dispatch_old_data(self):
        self.edit(fix=False)
        api.collect(self.src)
        self.edit(fix=True)
        self.screen()
        self.assertFalse(self.state()['tasks'])
        self.err.write_text('ERROR sample\n')
        api.collect(self.src)
        self.screen()
        self.edit(enabled=False)
        self.assertFalse(automation.work('track'))
        self.edit(enabled=True,repos=['other'])
        with patch('backend.integrations.request',return_value='auth') as req:
            automation.work('track')
            self.assertEqual(req.call_count,0)
        self.assertEqual(self.task()['state'],'待提交')

    def test_no_repost_on_ambiguous_submission(self):
        api.collect(self.src)
        self.screen()
        with patch('backend.integrations.request',side_effect=['cookie',ValueError('timeout')]):
            automation.work('track')
        t=self.task()
        self.assertEqual(t['state'],'需核对')
        body=json.loads(t['payload'])
        api.retry(dict(task=t['id']))
        page=dict(items=[dict(id='recovered',title=body['title'])],nextCursor=None)
        with patch('backend.integrations.request',side_effect=['cookie',page,'cookie',dict(body,status='testing')]) as req:
            automation.work('track')
            self.assertFalse(any(call.args[0].endswith('/api/tasks') for call in req.call_args_list))
        self.assertEqual(self.task()['remote'],'recovered')
        self.assertEqual(self.task()['state'],'testing')

    def test_retry_declined_duplicate_while_running_and_deployed_recurrence(self):
        self.edit(deployVersion='v1')
        self.log.write_text('ERROR sample 101\n    at charge\nERROR sample 102\n')
        api.collect(self.src)
        self.screen()
        with patch('backend.integrations.request',side_effect=['cookie',integrations.RemoteError('HTTP 429')]):
            automation.work('track')
        t=self.task()
        self.assertEqual(t['state'],'待提交')
        api.retry(dict(task=t['id']))
        body=self.dispatch()
        self.assertTrue(body['execution']['autoDeploy'])
        self.assertIn('at charge',body['description'])
        self.err.write_text('ERROR sample 103\n')
        api.collect(self.src)
        self.screen()
        self.assertEqual(len(self.state()['tasks']),1)
        with db() as c:
            c.execute('update tracking set due=0')
        with patch('backend.integrations.request',side_effect=['cookie',dict(body,status='success')]):
            automation.work('track')
        self.assertIsNone(self.task()['deployed'])
        with db() as c:
            c.execute('update tracking set due=0')
        with patch('backend.integrations.request',side_effect=['cookie',dict(body,status='success',deploymentNo='DP'),
                                                              dict(status='SUCCEEDED',deployNo='DP',progress=100)]):
            automation.work('track')
        self.assertIsNotNone(self.task()['deployed'])
        api.collect(self.src)
        self.assertIsNone(self.task()['verified'])
        with db() as c:
            c.execute('update tracking set deployed=deployed-61')
        api.collect(self.src)
        self.assertIsNone(self.task()['verified'])
        with self.err.open('a') as f:
            f.write('INFO health ok\n')
        api.collect(self.src)
        self.assertIsNone(self.task()['verified'])
        self.screen('{"findings":[]}')
        self.assertIsNotNone(self.task()['verified'])
        self.assertEqual(self.state()['issues'][0]['status'],'已解决')
        with self.log.open('a') as f:
            f.write('ERROR sample 104\n')
        api.collect(self.src)
        self.screen()
        self.assertEqual(len(self.state()['tasks']),2)
        self.assertIsNotNone(self.state()['tasks'][1]['recurrence'])
        self.assertIn('复发',self.task()['payload'])
        self.assertEqual(self.state()['issues'][0]['amount'],4)

    def test_invalid_decision_does_not_create_task(self):
        api.collect(self.src)
        for bad in (decision(2),decision(1,'false'),'{"findings":[{}]}','{}'):
            self.screen(bad)
            self.assertFalse(self.state()['tasks'])
            api.retry(dict(source=self.src))
        self.screen('{"findings":[]}')
        self.assertFalse(self.state()['tasks'])

    def test_manual_mode_legacy_no_background_and_date_isolation(self):
        self.edit(triage=False,fix=False,interval=0)
        api.tick()
        self.assertEqual(self.state()['scans'],[])
        self.assertEqual(api.collect(self.src)['queued'],0)
        self.assertFalse(automation.work('screen'))
        self.assertFalse(automation.work('track'))

    def test_multi_file_batches_confidence_and_masking(self):
        self.err.write_text('ERROR query failed token=never-share\n    at org.test.Service\n')
        self.assertEqual(api.collect(self.src)['queued'],2)
        messages=[self.screen(),self.screen()]
        self.assertNotIn('never-share',str(messages))
        self.assertIn('org.test.Service',str(messages))
        self.assertEqual(len(self.state()['tasks']),2)
        self.assertEqual(api.collect(self.src)['queued'],0)
        self.assertFalse(automation.work('screen'))

    def test_deferred_batch_does_not_send_to_new_model_without_confirmation(self):
        api.collect(self.src)
        self.edit(provider=self.create('provider',name='next',model='v2',url='https://new.invalid',secret='s'))
        with patch('backend.integrations.ask') as ask:
            automation.work('screen')
            ask.assert_not_called()
        api.retry(dict(source=self.src))
        self.screen()
        self.assertEqual(self.task()['state'],'待提交')

    def test_ambiguous_receipt_without_match_keeps_one_reservation(self):
        api.collect(self.src)
        self.screen()
        with patch('backend.integrations.request',side_effect=['cookie',ValueError('timeout')]):
            automation.work('track')
        for _ in range(2):
            api.retry(dict(task=self.task()['id']))
            with patch('backend.integrations.request',side_effect=['cookie',dict(items=[])]) as req:
                automation.work('track')
                self.assertIn('/tasks/page?',req.call_args.args[0])
            self.assertEqual(self.task()['state'],'需核对')
        self.assertEqual(len(self.state()['tasks']),1)

    def test_rule_reoccurrence_reopens_before_screening(self):
        self.log.write_text('ERROR critical payment 1\n')
        api.collect(self.src)
        self.screen()
        body=self.dispatch()
        with patch('backend.integrations.request',side_effect=['cookie',dict(body,status='success',deploymentNo='D'),
                                                              dict(status='SUCCEEDED',deployNo='D',progress=100)]):
            integrations.sync_task(self.task()['id'])
        with self.log.open('a') as f:
            f.write('ERROR critical payment 2\n')
        api.collect(self.src)
        self.assertIsNotNone(self.task()['recurrence'])
        self.assertEqual(self.state()['issues'][0]['status'],'待处理')
        self.screen('{"findings":[]}')
        self.assertEqual(len(self.state()['tasks']),1)

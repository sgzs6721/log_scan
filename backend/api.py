import asyncio
import json
import os
import re
import uuid
from contextlib import asynccontextmanager
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

from . import auth, demo, automation, evidence
from .batches import observe, provider_key
from .integrations import AI_LIMITS, AutoDev, dsh_binary, ask, diagnose, endpoint, models, payload, submit, sync_task
from .reader import matcher
from .scan import fetch, scan
from .store import LOCAL, audit, config, db, expand, init, now, one, pack, rows, save


def collect(sid, scope='', limit=None):
    report = scan(sid,scope,limit)
    with db() as c:
        source = config(c,sid)
        if source.get('triage') and not scope:
            observe(c,source)
        if source['auto'] and not source.get('triage') and not scope:
            candidates = [v for v in report['issues'] if c.execute("""
              select id from issues where id=? and level='ERROR' and status='待处理'
              and not exists(select 1 from analysis where issue=? and ts>?)""",(v,v,now()-86400)).fetchone()][:3]
        else:
            candidates = []
    report['diagnosed'] = 0
    report['errors'] = []
    for iid in candidates:
        try:
            diagnose(iid)
            report['diagnosed'] += 1
        except Exception as e:
            report['errors'].append(str(e))
    return report


def tick():
    with db() as c:
        sources = [expand(r) for r in c.execute("select * from config where kind='source'")]
        for s in sources:
            if s['enabled'] and s['interval'] and not c.execute(
                "select 1 from scans where source=? and scope='' and ts>?",(s['id'],now()-60*s['interval'])).fetchone():
                try:
                    collect(s['id'])
                except ValueError:
                    pass


async def worker(stage):
    while True:
        try:
            if await asyncio.to_thread(automation.work,stage):
                continue
        except Exception as exc:
            with db() as c:
                audit(c,'自动化调度异常',str(exc)[:160])
        await asyncio.sleep(3)


async def schedule():
    while True:
        await asyncio.sleep(5)
        try:
            await asyncio.to_thread(tick)
        except Exception as e:
            with db() as c:
                audit(c,'定时任务异常',str(e)[:160])


@asynccontextmanager
async def lifespan(app):
    init()
    auth.init_accounts()
    demo.seed()
    jobs = [asyncio.create_task(schedule()), asyncio.create_task(worker('screen')),
            asyncio.create_task(worker('track'))]
    try:
        yield
    finally:
        for job in jobs:
            job.cancel()
        await asyncio.gather(*jobs,return_exceptions=True)


app = FastAPI(lifespan=lifespan,docs_url=None,redoc_url=None,openapi_url=None)
app.include_router(auth.router)


@app.middleware('http')
async def guard(request: Request, call_next):
    host = request.headers.get('host','')
    api = request.scope['path'].startswith('/api/')
    markers = ('1', 'v2-1') if auth.HTTPS else ('1',)
    if (host.split(':')[0] not in ['127.0.0.1','localhost'] or
        urlsplit(request.headers.get('origin','http://'+host)).netloc!=host or
        request.headers.get('sec-fetch-site')=='cross-site' or
        (api and request.headers.get('x-logscan') not in markers)):
        return JSONResponse({'error':'仅允许本机工作台访问'},403)
    res = await asyncio.to_thread(auth.authorize, request) if api else None
    if res is None:
        res = await call_next(request)
    res.headers['Cache-Control']='no-store'
    res.headers['Content-Security-Policy']="default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    res.headers['X-Content-Type-Options']='nosniff'
    return res


@app.exception_handler(RequestValidationError)
async def validation_error(req, exc):
    return JSONResponse({'error':'请求参数格式不正确'}, 422)


@app.exception_handler(Exception)
async def unexpected(req,exc):
    return JSONResponse({'error':'服务执行异常，请检查配置和服务端输出'},500)


@app.exception_handler(ValueError)
@app.exception_handler(KeyError)
@app.exception_handler(TypeError)
async def invalid(req,exc):
    return JSONResponse({'error':str(exc) if isinstance(exc,ValueError) else '请检查必填字段或上游数据格式'},400)


def file_rules(data):
    rules = data.get('rules', [data])
    if not isinstance(rules, list) or not 1 <= len(rules) <= 200:
        raise ValueError('请填写 1 至 200 条文件名规则')
    result = []
    for i, rule in enumerate(rules, 1):
        prefix = f'第 {i} 条文件名规则'
        if not isinstance(rule, dict) or rule.get('mode', 'exact') not in ('exact', 'glob', 'regex'):
            raise ValueError(prefix + '的匹配方式无效')
        pattern = rule.get('pattern')
        if not isinstance(pattern, str) or not 1 <= len(pattern.strip()) <= 180 or '/' in pattern or '\0' in pattern:
            raise ValueError(prefix + '需填写 1 至 180 个字符，不能包含目录分隔符')
        item = dict(mode=rule.get('mode', 'exact'), pattern=pattern.strip())
        if item in result:
            raise ValueError(prefix + f'与第 {result.index(item)+1} 条重复')
        try:
            matcher(item)
        except (re.error, OverflowError, RecursionError) as exc:
            raise ValueError(prefix + '的正则无效：' + str(exc)) from exc
        result.append(item)
    # Keep the original wire format for single-file sources.
    return result[0] if len(result) == 1 else dict(rules=result)


def validate(c, data):
    kind = data['kind']
    key = 'auto' if kind=='auto' else data.get('id') or uuid.uuid4().hex
    old = config(c,key,kind,True) if c.execute('select 1 from config where id=?',(key,)).fetchone() else {}
    if old.get('demo') or key=='local' or (not old and data.get('id') and kind!='auto'):
        raise ValueError('此配置无法修改')
    def field(name, default=''):
        return str(data.get(name,default)).strip()
    def number(name, low, high, default):
        raw = data.get(name,default)
        if type(raw) is not int and not (isinstance(raw,str) and re.fullmatch(r'[0-9]{1,8}',raw)):
            raise ValueError(f'请填写 {low} 至 {high} 的整数')
        value = int(raw)
        if not low<=value<=high:
            raise ValueError(f'数值范围为 {low} 至 {high}')
        return value
    body = {'name':field('name','AutoDev')[:80]}
    secret = ''
    if not body['name']:
        raise ValueError('请填写名称')
    if kind in ('project','source'):
        body['instructions'] = field('instructions')
        if len(body['instructions']) > 2000:
            raise ValueError('AI 分析指令最多 2000 字')
    if kind=='project':
        body['stack'] = field('stack')[:300]
        body.update(remote=field('remote'),environment=field('environment','生产'))
        if old and body['remote']!=old['remote']:
            for r in c.execute("select body from config where kind='source'"):
                source = json.loads(r[0])
                if source['project']==key and (source['repos'] or source.get('fix')):
                    raise ValueError('更换项目前请先关闭各日志源的自动提交并解绑重点组件')
    elif kind=='server':
        body.update(host=field('host'),user=field('user'),port=number('port',1,65535,22))
        if not all(re.fullmatch('[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,252}',body[k]) for k in ('host','user')):
            raise ValueError('主机名或 SSH 用户名无效')
        if old and any(body[k]!=old[k] for k in ['host','user','port']):
            raise ValueError('为隔离读取进度，更换连接地址请新增服务器')
    elif kind=='source':
        project = config(c,data['project'],'project')
        config(c,data['server'],'server')
        if project.get('demo'):
            raise ValueError('请先添加正式项目')
        body.update(project=data['project'],server=data['server'],side=field('side','后端'),
             path=field('path'),zone=field('zone','Asia/Shanghai'),**file_rules(data),
             limit=number('limit',1,8192,1024),interval=number('interval',0,1440,0),provider=field('provider'),
             repos=data.get('repos',[]),warn=bool(data.get('warn',True)),enabled=bool(data.get('enabled',True)),auto=bool(data.get('auto')))
        if old and any(body[k]!=old[k] for k in ['project','server','path']):
            raise ValueError('更换项目、服务器或目录请新建日志源，原进度会保留')
        if not Path(body['path']).is_absolute():
            raise ValueError('请填写绝对日志目录')
        try:
            ZoneInfo(body['zone'])
        except ZoneInfoNotFoundError:
            raise ValueError('无效时区')
        for option in ('triage','fix','fixAgent'):
            if option in data and type(data[option]) is not bool:
                raise ValueError('自动化开关格式无效')
        body.update(triage=data.get('triage',False),fix=data.get('fix',False),
                    fixAgent=data.get('fixAgent',True),deployVersion=field('deployVersion'),
                    watchMinutes=number('watchMinutes',1,43200,60))
        if body['triage']:
            body['auto'] = False
            if not body['provider']:
                raise ValueError('AI 筛选需要选择供应商')
        if body['deployVersion'] and not body['fix']:
            raise ValueError('请先开启自动提交修复')
        if body['fix']:
            if not body['triage'] or not project.get('remote'):
                raise ValueError('自动提交需要开启 AI 筛选并绑定 AutoDev 项目')
            if not c.execute("select 1 from config where kind='auto'").fetchone():
                raise ValueError('请先配置 AutoDev 连接')
            if config(c,'auto').get('authMode')=='key':
                if body['deployVersion']:
                    raise ValueError('API Key 仅用于发布任务，请在 AutoDev 审核后部署')
            elif not body['repos']:
                raise ValueError('账号模式请先选择重点组件')
        if body['provider'] or body['auto']:
            config(c,body['provider'],'provider')
        if (not isinstance(body['repos'],list) or (body['repos'] and not project['remote'])
                or not all(isinstance(r,str) and r.strip() for r in body['repos'])
                or len(set(body['repos']))!=len(body['repos'])):
            raise ValueError('请先绑定 AutoDev 项目')
    elif kind in ('auto','provider'):
        body['url'] = endpoint(field('url'))
        if kind=='auto':
            mode = field('authMode', 'account' if field('username') else 'key')
            if mode not in ('key','account'):
                raise ValueError('无效的 AutoDev 认证方式')
            body.update(authMode=mode,username=field('username') if mode=='account' else '')
            if mode=='account' and not body['username']:
                raise ValueError('请填写 AutoDev 账号')
        else:
            body.update(model=field('model'),engine=field('engine','direct'))
            if body['engine'] not in ('dsh','direct'):
                raise ValueError('无效调用方式')
        if body['url']==old.get('url') and body.get('username')==old.get('username'):
            secret = old['secret']
        secret = data.get('secret') or secret
        if not isinstance(secret,str) or not secret.strip():
            raise ValueError('首次配置或更换地址、认证方式、账号时请重新填写凭据')
        if body.get('authMode')=='key':
            secret = secret.strip()
            if not re.fullmatch(r'adv_[A-Za-z0-9_-]{43}',secret):
                raise ValueError('请填写 AutoDev 生成的完整任务 API Key')
            body['keyId'] = old.get('keyId') if old.get('secret')==secret else uuid.uuid4().hex
    else:
        raise ValueError('未知配置')
    return key,kind,body,secret


@app.post('/api/config/{action}')
def configure(action:str,data:dict):
    with db() as c:
        key,kind,body,secret = validate(c,data)
        if action=='save':
            if kind=='provider' and not body['model']:
                raise ValueError('请选择或输入模型 ID')
            if kind=='auto':
                for row in c.execute("select body from config where kind='source'"):
                    source = json.loads(row[0])
                    if not source.get('fix'):
                        continue
                    if body['authMode']=='key' and source.get('deployVersion'):
                        raise ValueError('切换到 API Key 前请关闭日志源的自动部署')
                    if body['authMode']=='account' and not source['repos']:
                        raise ValueError('切换到账号模式前请为自动提交的日志源选择重点组件')
            save(c,key,kind,body,secret)
            audit(c,'保存配置',body['name'])
            return {'id':key}
        if action=='probe' and kind=='source':
            server = config(c,body['server'])
            files = fetch(body,server,{},0)
            unmatched = []
            for rule in body.get('rules', []):
                match = matcher(rule)
                if not any(match(f['name']) for f in files):
                    unmatched.append(rule['pattern'])
            return dict(files=files, unmatched=unmatched)
    private = dict(body,secret=secret)
    if kind=='provider' and action=='models':
        return {'models':models(private)}
    if kind=='provider' and action=='probe':
        ask(private,'请只回复 OK')
        return {'ok':True}
    if kind=='auto' and action=='probe':
        return AutoDev(private).options()
    raise ValueError('不支持的操作')


@app.post('/api/remove')
def remove(data:dict):
    with db() as c:
        key=data['id']
        item=config(c,key)
        if key=='local' or item.get('demo'):
            raise ValueError('内置配置不能删除')
        for r in c.execute("select body from config where kind='source'"):
            s=json.loads(r[0])
            if key in (s['server'],s['project'],s['provider']) or (key=='auto' and s.get('fix')):
                raise ValueError('仍有关联日志源，请先解除绑定')
        if c.execute('select 1 from scans where source=?',(key,)).fetchone():
            raise ValueError('已有读取历史，请停用日志源以保留审计记录')
        c.execute('delete from config where id=?',(key,))
        audit(c,'移除配置',item['name'])
    return {}


@app.get('/api/state')
def workspace(request: Request, hours:int=24, demoMode:bool=True, project:str='', until:int=0):
    data = state(hours, demoMode, project, until)
    if request.state.user['admin']:
        return data
    configs = [{k: item[k] for k in ('id','name','kind','demo','project','side') if k in item}
               for item in data['configs'] if item['kind'] in ('project','source')]
    return dict(configs=configs, **{k:data[k] for k in ('issues','counts','start','end','health','scans')})


def state(hours:int=24, demoMode:bool=True, project:str='', until:int=0):
    if hours not in [1,6,24,168,720]:
        raise ValueError('时间范围不正确')
    end = until or now()
    start = end-hours*3600
    with db() as c:
        configs=[expand(r) for r in c.execute('select * from config')]
        active = [s['id'] for s in configs if s['kind']=='source' and bool(s.get('demo'))==demoMode and
                  (not project or project==s['project'])]
        args = pack(active)
        health = rows(c,'''select source,state,ts,error,lines,bytes from scans where id in
            (select max(id) from scans where scope='' and source in
            (select value from json_each(?)) group by source)''',args)
        scans = rows(c,"select * from scans where source in (select value from json_each(?)) order by id desc limit 200",args)
        issues = rows(c,"""select i.*,count(*) as count,max(e.ts) as recent,
               (select state from analysis a where a.issue=i.id order by id desc limit 1) as ai
               from events e join issues i on e.issue=i.id where e.ts>? and e.ts<=?
               and i.source in (select value from json_each(?)) group by i.id order by recent desc""",start,end,args)
        counts = rows(c,"""select (e.ts-?-1)/? as bucket,i.level,count(*) as n,sum(i.status='待处理') as pending
            from events e join issues i on e.issue=i.id where e.ts>? and e.ts<=?
            and i.source in (select value from json_each(?)) group by bucket,i.level""",
            start,hours*75,start,end,args)
        batches=rows(c,"""select source,state,count(*) as count,min(due) as due,max(updated) as updated,
              (select detail from batches x where x.source=b.source and x.state=b.state
               order by x.updated desc,x.id desc limit 1) as detail
              from batches b where source in (select value from json_each(?)) group by source,state""",args)
        tasks=rows(c,"""select t.*,i.source,i.title,w.attempts,w.error,w.due,w.deployed,w.verified,w.recurrence,
                length(w.route)>0 as automatic from tasks t join issues i on t.issue=i.id
                left join tracking w on t.id=w.task
                where i.source in (select value from json_each(?)) order by t.id desc limit 200""",args)
        return dict(configs=configs,health=health,issues=issues,counts=counts,scans=scans,batches=batches,tasks=tasks,start=start,end=end,
          audit=rows(c,'select * from audit order by id desc limit 100'),
          local=os.getenv('LOGSCAN_ROOT',str(LOCAL)),dsh=dsh_binary(),aiLimits=AI_LIMITS)


@app.post('/api/scan')
def manual(data:dict):
    scope=data.get('date','')
    if scope:
        scope=date.fromisoformat(scope).isoformat()
    limit=int(data.get('limit') or 0)
    if not 0<=limit<=8192:
        raise ValueError('上限为 8192 KiB')
    return collect(data['id'],scope,limit)


@app.get('/api/issue/{iid}')
def detail(iid:str,page:int=0):
    with db() as c:
        issue=one(c,'select * from issues where id=?',iid)
        source=config(c,issue['source'])
        return dict(issue=issue, events=evidence.samples(c,source,iid,20,max(page,0)*20),
                    history=rows(c,'select * from analysis where issue=? order by id desc limit 50',iid))


@app.post('/api/issue/{iid}/{action}')
def change(iid:str,action:str,data:dict):
    if action=='diagnose':
        return diagnose(iid,data.get('provider'),data.get('model'),data.get('engine'))
    if action=='submit':
        return submit(iid,data)
    with db() as c:
        if action=='preview':
            return dict(preview=payload(c,iid,data),url=config(c,'auto')['url'])
        if action=='update' and data['status'] in ['待处理','处理中','已解决','已忽略']:
            note = data['note'][:2000] if 'note' in data else None
            c.execute('update issues set status=?,note=coalesce(?,note) where id=?',(data['status'],note,iid))
            audit(c,data['status'],iid)
            return {}
    raise ValueError('不支持的操作')


@app.post('/api/automation/retry')
def retry(data:dict):
    with db() as c:
        c.execute('begin immediate')
        if 'task' in data:
            tid = data['task']
            task = one(c,'select * from tracking where task=?',tid)
            if task['deployed'] or not task['error']:
                raise ValueError('任务当前无需重试')
            c.execute('update tracking set due=? where task=?',(now(),tid))
            audit(c,'重试任务',str(tid))
        else:
            s = config(c,data['source'],'source')
            if not s.get('triage') or not s['enabled']:
                raise ValueError('请启用日志源和 AI 筛选')
            c.execute("""update batches set due=?,provider=? where source=? and state='重试中'""",
                      (now(),provider_key(c,s),s['id']))
            audit(c,'重试 AI 筛选',s['name'])
    return {}


@app.post('/api/sync')
def sync(data:dict):
    return sync_task(data['id'],data.get('bind',''))


app.mount('/',StaticFiles(directory='opendesign/mockups/log-scan/dist',html=True,check_dir=False))

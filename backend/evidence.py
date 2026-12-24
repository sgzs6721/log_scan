"""Request facts and bounded, project-local evidence for the UI and model."""
import hashlib
import json
import math
import re

from .orbit_context import related, is_progress
from .privacy import clean
from .store import pack, rows

METHODS = 'GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|CONNECT|TRACE'
request_line = re.compile(r'\b('+METHODS+r')\s+(/[^\s?"#]*)')
dynamic = re.compile(r'(?i)^(?:\d+|[\da-f]{12,}|[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}|DP-[\w-]+|[\w=-]{32,})$')
id_field = re.compile(r'(?i)\b(trace[_-]?id|request[_-]?id|req[_-]?id)\s*[=:]\s*([\w.:-]{1,128})')
exception = re.compile(r'\b([\w$]*(?:Exception|Error)|E[A-Z_]{3,})\b')
service_event = re.compile(r'\b(Starting|Started|Stopping|Stopped|Restarting|Restarted|Failed to start)\s+([\w@.-]+)')
deployment = re.compile(r'\bDP-[\d]{8}-[\d]{6}-[A-Za-z0-9]+\b')
roles = ('网关','系统','部署')
MAX_SIGNALS = 12000


def token(value):
    if isinstance(value,(int,str)) and re.fullmatch(r'[\w.:@-]{1,128}',str(value)):
        value = clean(str(value))
        if '*' not in value and value not in ('-', 'null','undefined'):
            return value
    return ''


def status(value):
    return int(value) if re.fullmatch('[1-5][0-9]{2}',str(value)) else None


def facts(line, obj, ts, source, file, offset, eid, message):
    req = obj.get('req') or obj.get('request')
    req = req if isinstance(req,dict) else {}
    res = obj.get('res') or obj.get('response')
    res = res if isinstance(res,dict) else {}
    up = obj.get('upstream')
    up = up if isinstance(up,dict) else {}
    error = obj.get('err') or obj.get('error')
    error = error if isinstance(error,dict) else {}
    ids = {key.lower().replace('_','').replace('-',''):val for key,val in id_field.findall(line)} if not obj else {}
    trace = token(obj.get('traceId') or obj.get('trace_id') or obj.get('trace.id') or ids.get('traceid'))
    rid = token(obj.get('reqId') or obj.get('requestId') or obj.get('request_id') or ids.get('reqid') or ids.get('requestid'))
    pid,host = token(obj.get('pid')),token(obj.get('hostname'))
    request = pack([host,pid,rid]) if rid else ''
    method = token(req.get('method') or obj.get('method') or obj.get('httpMethod')).upper()
    url = req.get('url') or obj.get('url') or obj.get('path') or obj.get('uri') or obj.get('route')
    match = request_line.search(message)
    if match and not url:
        method,url = match.groups()
    code = status(res.get('statusCode') or obj.get('statusCode') or obj.get('status'))
    if not obj:
        m = re.search(r'(?:HTTP/[\d.]+["\s]+|status(?:Code)?["\s:=]+)([1-5]\d\d)\b',line,re.I)
        code = int(m[1]) if m else None
    route = endpoint = ''
    if re.fullmatch(METHODS,method) and isinstance(url,str) and url.startswith('/'):
        path = re.split(r'[?#\s]',url,1)[0]
        endpoint = hashlib.sha256((method+' '+path).encode()).hexdigest()[:32]
        template = obj.get('route')
        if not isinstance(template,str) or not template.startswith('/'):
            template = path
        path_parts = clean(re.split(r'[?#\s]',template,1)[0]).split('/')
        route = '/'.join(':id' if dynamic.fullmatch(v) else v for v in path_parts)[:240]
    duration = obj.get('responseTime',obj.get('durationMs'))
    if not isinstance(duration,(int,float)) or not 0 <= duration < 86400000 or not math.isfinite(duration):
        duration = None
    failure = exception.search(message)
    kind = token(error.get('code') or error.get('type') or error.get('name') or obj.get('errorType') or
                 (failure[1] if failure else None))
    category = source.get('side','后端')
    service = token(obj.get('service'))
    deploy = deployment.search(line if not obj else message)
    action = service_event.search(message)
    if action and ('systemd[' in line or category=='系统'):
        category,service,message = '系统',token(action[2]),action[0]
    elif not obj and ('upstream:' in line or (' HTTP/' in line and code)):
        category = '网关'
    if category=='网关':
        for cause in ('Connection refused','upstream timed out','prematurely closed','no live upstreams','reset by peer'):
            if cause.lower() in message.lower():
                kind=cause
                break
        if not obj:
            message = kind or '网关请求'
    if category=='部署' and deploy:
        message = clean(message)[:160]
    # Do not index entire request objects, query strings, hosts or client IPs.
    data = dict(eid=eid,ts=ts,source=source['id'],file=file,offset=offset,category=category,
                request=request,trace=trace,reqId=rid,pid=pid,method=method if route else '',
                route=route,endpoint=endpoint,status=code,duration=round(duration,2) if duration is not None else None,
                service=service,upstream=token(up.get('service') or obj.get('upstreamService')),
                upstreamStatus=status(up.get('statusCode') or obj.get('upstreamStatus')),
                deployNo=token(obj.get('deployNo') or (deploy[0] if deploy else None)),
                operation=clean(obj['operation'])[:80] if isinstance(obj.get('operation'),str) else '',
                error=kind,message=clean(message)[:240])
    millis=obj.get('time') or obj.get('timestamp')
    if isinstance(millis,int) and millis//1000==ts:
        data['millis']=millis%1000
    return {k:v for k,v in data.items() if v is not None and v!=''}


def insert(c, source, data):
    req,trace = data.get('request'),data.get('trace')
    if not data.get('route') and (req or trace):
        column,value = ('request',req) if req else ('trace',trace)
        row = c.execute(f'''select body from signals where source=? and {column}=? and ts between ? and ?
                            and endpoint is not null order by ts desc,seq desc limit 1''',
                        (source['id'],value,data['ts']-300,data['ts'])).fetchone()
        if row:
            prev = json.loads(row[0])
            if not prev.get('status') and (not trace or not prev.get('trace') or trace==prev['trace']):
                for key in ('method','route','endpoint','operation','trace','upstream','deployNo'):
                    if key in prev:
                        data.setdefault(key,prev[key])
    if is_progress(data):
        data.update(operation='查询部署进度',upstream='Orbit Deploy')
    c.execute('''insert or ignore into signals(eid,source,project,ts,request,trace,endpoint,category,body)
                 values(?,?,?,?,?,?,?,?,?)''',
              (data['eid'],source['id'],source['project'],data['ts'],req,data.get('trace'),
               data.get('endpoint'),data['category'],pack(data)))


def title_for(data,title):
    if data.get('route') and (data.get('status',0)>=400 or data.get('error')):
        if data.get('status',0)<400:
            return f"{data['method']} {data['route']} · {data['error']}"
        title = f"HTTP {data['status']} {data['method']} {data['route']}"
        if data.get('error'):
            title += ' · '+data['error']
    return title[:360]


def public(data, relation):
    return dict({k:v for k,v in data.items() if k not in ('eid','request','endpoint')},relation=relation)


def timeline(c, project, data):
    sid,ts,eid = data['source'],data['ts'],data['eid']
    items = {eid:public(data,'异常')}
    def add(relation,where,args,order='ts,seq',limit=8):
        sql = f'select eid,body from signals where project=? and {where} order by {order} limit ?'
        for key,body in c.execute(sql,(project,*args,limit)):
            if key not in items:
                items[key]=public(json.loads(body),relation)
    if data.get('request'):
        add('同一请求','source=? and request=? and ts between ? and ?',
            (sid,data['request'],ts-300,ts+30),'ts desc,seq desc')
    if data.get('trace'):
        add('同一链路','trace=? and ts between ? and ?',(data['trace'],ts-300,ts+30))
    if data.get('request') or data.get('trace'):
        for key,item in list(items.items()):
            if key!=eid and item.get('trace') and data.get('trace') and item['trace']!=data['trace']:
                del items[key]
    if data.get('deployNo'):
        add('同一发布',"category='部署' and ts between ? and ? and json_extract(body,'$.deployNo')=?",
            (ts-600,ts+600,data['deployNo']))
    if not data.get('estimated') and data.get('endpoint') and data.get('status',0)>=400:
        add('同一路径',"""source=? and endpoint=? and ts>? and ts<=?
            and json_extract(body,'$.status') between 200 and 299 and json_extract(body,'$.estimated') is null""",
            (sid,data['endpoint'],ts,ts+120),'ts,seq',1)
        for op,direction,edge in [('<','desc',ts-120),('>','asc',ts+120)]:
            add('同一路径',f'''source=? and endpoint=? and ts {op} ? and ts between ? and ?
                and json_extract(body,'$.status') is not null and json_extract(body,'$.estimated') is null''',
                (sid,data['endpoint'],ts,min(edge,ts),max(edge,ts)),f'ts {direction},seq {direction}',3)
    if not (data.get('trace') or data.get('request') or data.get('endpoint')):
        for op,direction in [('<','desc'),('>','asc')]:
            add('相邻日志',f'''source=? and ts between ? and ? and json_extract(body,'$.file')=?
                and json_extract(body,'$.offset') {op} ? and request is null and trace is null''',
                (sid,ts-10,ts+10,data['file'],data['offset']),f"json_extract(body,'$.offset') {direction}",2)
    if not data.get('estimated') and (data.get('status',0)>=500 or data.get('error') or data.get('severity')=='ERROR'):
        add('同期网关',"""category='网关' and ts between ? and ? and
            (json_extract(body,'$.status')>=500 or json_extract(body,'$.error') is not null)""",
            (ts-2,ts+2),'abs(ts-'+str(ts)+'),seq',4)
        add('同期变更',"category in ('系统','部署') and ts between ? and ?",(ts-30,ts+60),
            'abs(ts-'+str(ts)+'),seq',6)
    if not data.get('estimated'):
        items.update(related(data))
    return items


def enrich(c,project,eid,save=False):
    row=c.execute('select body from event_context where eid=?',(eid,)).fetchone()
    cached=json.loads(row[0]) if row else {}
    live=c.execute('select body from signals where eid=?',(eid,)).fetchone()
    if not live and not cached:
        return {}
    data=json.loads(live[0]) if live else cached['data']
    items=cached.get('items',{})
    items.update(timeline(c,project,data))
    ordered=sorted(items.values(),key=lambda x:(x['ts'],x.get('millis',0),x['source'],x['file'],x['offset']))
    if save:
        c.execute('insert or replace into event_context values(?,?)',(eid,pack(dict(data=data,items=items))))
    result=dict(request=public(data,'异常'),timeline=ordered)
    success=next((v for v in ordered if v['relation']=='同一路径' and v['ts']>data['ts']
                  and 200<=v.get('status',0)<300),None)
    if success:
        result['successAfter']=success['ts']-data['ts']
    return result


def samples(c,source,iid,limit=3,offset=0):
    events=rows(c,'select * from events where issue=? order by ts desc,offset desc,id desc limit ? offset ?',iid,limit,offset)
    for event in events:
        event.update(enrich(c,source['project'],event['id']))
    return events


def finish(c,source,ids):
    # Keep evidence after the rolling signal index evicts the underlying rows.
    for eid in ids:
        enrich(c,source['project'],eid,True)
    # Freeze late evidence for old incidents before their signals age out.
    retiring=c.execute('''select s.eid from signals s join event_context x on x.eid=s.eid
        where s.source=? and s.seq <= (select seq from signals where source=?
        order by seq desc limit 1 offset ?)''',(source['id'],source['id'],MAX_SIGNALS)).fetchall()
    for row in retiring:
        enrich(c,source['project'],row[0],True)
    c.execute('''delete from signals where source=? and seq <=
        (select seq from signals where source=? order by seq desc limit 1 offset ?)''',
        (source['id'],source['id'],MAX_SIGNALS))

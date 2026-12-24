import base64
import hashlib
import json
import io
import os
import re
import shlex
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from . import evidence
from .privacy import mask
from .batches import enqueue, mark_recurrence
from .store import HOME, LOCAL, config, db, now, pack, rows

reader = Path(__file__).with_name('reader.py')
locks = {}
stamp = re.compile(r'\d{4}[-/]\d\d[-/]\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?|\d{2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}')
failure = re.compile(r'(?i)\b(?:fatal|critical|panic|error|severe|uncaught|unhandledrejection|traceback|failed|timeout|\w*(?:Exception|Error))\b|异常|报错|失败|超时|崩溃')
warning = re.compile(r'(?i)\bwarn(?:ing)?\b|警告|告警')
http = re.compile(r'(?:HTTP/[\d.]+["\s]+|status(?:Code)?["\s:=]+)([45]\d\d)\b',re.I)


def digest(*args):
    return hashlib.sha256(pack(args).encode()).hexdigest()[:32]


def fetch(source, server, positions, limit):
    path = source['path']
    if server['id'] == 'local':
        root = (HOME/'examples' if source.get('demo') else Path(os.getenv('LOGSCAN_ROOT',LOCAL))).resolve()
        if not Path(path).resolve().is_relative_to(root):
            raise ValueError(f'仅允许读取 {root} 下的文件')
        cmd = [sys.executable,'-I',str(reader)]
    else:
        cmd = ['ssh','-T','-oBatchMode=yes','-oStrictHostKeyChecking=yes','-oConnectTimeout=8',
               '-oClearAllForwardings=yes','-oForwardAgent=no','-p',str(server['port']),
               server['user']+'@'+server['host'], 'python3 -I -c '+shlex.quote(reader.read_text())]
    if 'rules' not in source:
        return run_reader(cmd, path, positions, limit, dict(mode=source['mode'], pattern=source['pattern']))
    try:
        return run_reader(cmd, path, positions, limit, dict(mode='rules', pattern='', rules=source['rules']))
    except ValueError as exc:
        if server['id'] == 'local' or str(exc) != '无效文件规则':
            raise
    # Old SSH forced commands support one pattern. Probe authorized names,
    # then read the union once to preserve file order and the shared byte limit.
    names = set()
    for rule in source['rules']:
        try:
            names.update(f['name'] for f in run_reader(cmd, path, {}, 0, rule))
        except ValueError as exc:
            if not str(exc).startswith('没有匹配的普通日志文件'):
                raise
    if not names:
        raise ValueError('没有匹配的普通日志文件，请核对目录和匹配规则')
    pattern = '|'.join(map(re.escape, sorted(names)))
    if len(pattern) > 180 or len(names) > 200:
        raise ValueError('旧版 SSH 读取程序无法合并这些文件，请升级读取程序或缩小匹配范围')
    return run_reader(cmd, path, positions, limit, dict(mode='regex', pattern=pattern))


def run_reader(cmd, path, positions, limit, selection):
    request = dict(path=path, positions=positions, limit=limit, **selection)
    try:
        data = subprocess.run(cmd, input=pack(request).encode(), capture_output=True,timeout=25)
    except subprocess.TimeoutExpired:
        raise ValueError('读取超时，请检查网络、匹配规则或目录大小')
    if data.returncode:
        raise ValueError('读取失败，请核对 SSH、known_hosts 和 Python 3 环境。'+mask(data.stderr.decode(errors='replace')[:220]))
    result = json.loads(data.stdout)
    if isinstance(result,dict):
        raise ValueError(result['error'])
    return result


def parse(line, zone, fallback):
    message, prefix, obj, raw = line, '', {}, None
    if line.startswith('{'):
        try:
            obj = json.loads(line)
            if not isinstance(obj,dict):
                obj = {}
            prefix = str(obj.get('level') or obj.get('severity') or '')
            prefix = {'40':'WARN','50':'ERROR','60':'FATAL'}.get(prefix,prefix)
            message = next((obj[k] for k in ('message','msg','event','error') if isinstance(obj.get(k),str) and obj[k]),prefix)
            raw = obj.get('timestamp') or obj.get('time') or obj.get('ts') or obj.get('@timestamp')
            if isinstance(raw,(int,float)):
                fallback = int(raw/1000 if raw>1e11 else raw)
        except (ValueError, AttributeError, OverflowError, RecursionError):
            pass
    t = stamp.search(str(raw) if obj else line[:2048])
    if t:
        val = t[0]
        try:
            if val[2]=='/':
                date = datetime.strptime(val,'%d/%b/%Y:%H:%M:%S %z')
            else:
                date = datetime.fromisoformat(val.replace('/','-'))
            fallback = int((date if date.tzinfo else date.replace(tzinfo=zone)).timestamp())
        except (ValueError,OverflowError):
            pass
        if not obj:
            message = line[t.end():].lstrip('] -')
    if fallback is not None and not 0 <= fallback <= 253402214400:
        fallback = None
    return message, prefix, obj, fallback


def classify(message,prefix,code,include_info=False):
    check = prefix+' '+message
    if failure.search(check) or (code and code>=500):
        level = 'ERROR'
    elif warning.search(check) or (code and code>=400):
        level = 'WARN'
    elif include_info:
        level = 'INFO'
    else:
        return None
    title = mask(re.sub(r'^\[?(?:ERROR|FATAL|WARN(?:ING)?|CRITICAL)\b[\] :|-]*','',message,flags=re.I))[:200] or level
    if code and code>=400:
        title = 'HTTP '+str(code)+' '+title
    return level,title


def parse_line(line, zone, fallback, include_info=False):
    message,prefix,_,ts = parse(line,zone,fallback)
    code = http.search(line)
    result = classify(message,prefix,int(code[1]) if code else None,include_info)
    return (*result,ts) if result else None


def ingest(c,s,f,raw,zone,scope,rid,backfill=False):
    sid,offset = s['id'],f['start']
    tail = c.execute("""select eid from log_tail where source=? and scope=? and filekey=?
                        and generation=? and end=?""",(sid,scope,f['key'],f['generation'],offset)).fetchone()
    pending = tail[0] if tail and not backfill else None
    hits=added=0
    groups=set()
    ids=[]
    collected=now()
    for chunk in io.BytesIO(raw):
        data=chunk[:-1]
        pos,offset = offset,offset+len(data)+1
        line = data[:32768].decode('utf-8','replace').rstrip('\r')
        if pending and re.match(r'^(?:\s+|Caused by:|Suppressed:|\.\.\. )',line) and not stamp.match(line.lstrip()) and not line.lstrip().startswith('{'):
            if not backfill and pending!="duplicate":
                c.execute("update events set sample=substr(sample || ?,1,6000) where id=? and length(sample)<6000",
                          ('\n'+mask(line)[:2048],pending))
            continue
        pending=None
        if not line.strip():
            continue
        message,prefix,obj,ts=parse(line.strip(),zone,None)
        if scope and (ts is None or datetime.fromtimestamp(ts,zone).date().isoformat()!=scope):
            continue
        eid=digest(sid,f['key'],pos,mask(line)[:4096] if s.get('demo') else hashlib.sha256(data).hexdigest())
        fact=evidence.facts(line,obj,ts if ts is not None else collected,s,f['name'],pos,eid,message)
        result=classify(message,prefix,fact.get('status'))
        if fact.get('category')=='网关' and fact.get('error') and not result:
            result=('ERROR',fact['error'])
        if obj and (obj.get('err') or obj.get('error')) and not result:
            result=('ERROR',fact.get('error') or mask(message)[:200] or 'ERROR')
        if result:
            fact['severity']=result[0]
        if ts is None:
            fact['estimated']=True
        evidence.insert(c,s,fact)
        if backfill:
            if c.execute('select 1 from events where id=?',(eid,)).fetchone():
                ids.append(eid)
            continue
        if not result or (not s['warn'] and result[0]=='WARN'):
            continue
        level,title=result
        title=evidence.title_for(fact,title)
        iid=fingerprint(sid,level,title)
        alias=c.execute('select issue from issue_alias where fingerprint=?',(iid,)).fetchone()
        if alias:
            iid=alias[0]
        hits+=1
        pending=eid
        ids.append(eid)
        sample=mask(line)[:4096]
        if record_event(c,sid,rid,iid,eid,level,title,fact['ts'],f['name'],pos,sample):
            added+=1
            groups.add(iid)
            if not scope and s.get('triage'):
                mark_recurrence(c,iid,rid,fact['ts'])
        else:
            pending='duplicate'
    if not backfill:
        c.execute('insert or replace into log_tail values(?,?,?,?,?,?)',
                  (sid,scope,f['key'],f['generation'],offset,pending))
    return hits,added,groups,ids


def fingerprint(sid, level, title):
    if title.startswith('HTTP ') and re.match(r'HTTP [45]\d\d [A-Z]+ /',title):
        return digest(sid,level,title)
    title=evidence.id_field.sub('',title)
    normalized = re.sub(r'(?i)\b[0-9a-f-]{12,}\b|\b\d+\b','#',title)
    return digest(sid, level, normalized, title[:8] if title.startswith('HTTP ') else '')


def record_event(c,sid,rid,iid,eid,level,title,ts,file,offset,sample):
    if not c.execute('insert or ignore into events values(?,?,?,?,?,?,?)',
                     (eid,iid,ts,file,offset,sample,rid)).rowcount:
        return False
    c.execute("""insert into issues(id,source,level,title,first,last,amount) values(?,?,?,?,?,?,1)
        on conflict(id) do update set amount=amount+1,first=min(first,excluded.first),
        last=max(last,excluded.last),status=case when status='已解决' and excluded.last>=last
        then '待处理' else status end""",(iid,sid,level,title,ts,ts))
    return True


def screen_lines(sid, file, raw):
    offset = file['start']
    for chunk in io.BytesIO(raw):
        data=chunk[:-1]
        text = mask(data.decode('utf8','replace').rstrip('\r'))
        if text.strip():
            eid = digest(sid, file['key'], offset, hashlib.sha256(data).hexdigest())
            for start in range(0,len(text),16000):
                yield dict(offset=offset, eid=eid, text=text[start:start+16000])
        offset += len(data)+1


def scan(sid, scope='', limit=None):
    lock = locks.setdefault(sid,threading.Lock())
    if not lock.acquire(blocking=False):
        raise ValueError('此日志源正在读取，请稍后重试')
    try:
        with db() as c:
            s = config(c,sid,'source')
            if not s['enabled']:
                raise ValueError('请先启用日志源')
            server = config(c,s['server'],'server')
            positions = {r['filekey']:json.loads(r['body']) for r in rows(c,'select * from positions where source=? and scope=?',sid,scope)}
            patterns = '、'.join(rule['pattern'] for rule in s.get('rules', [s]))
            rid = c.execute('insert into scans(source,ts,scope,path) values(?,?,?,?)',
                            (sid,now(),scope,server['name']+' · '+s['path'].rstrip('/')+'/'+patterns)).lastrowid
        try:
            files = fetch(s,server,positions,(limit or s['limit'])*1024)
            zone = ZoneInfo(s['zone'])
            lines = size = hits = added = queued = 0
            new = set()
            with db() as c:
                c.execute('begin immediate')
                if s != config(c,sid) or server != config(c,s['server']):
                    raise ValueError('配置发生变化，请重新读取')
                if s.get('triage') and c.execute(
                    "select count(*) from batches where source=? and data is not null",(sid,)).fetchone()[0] >= 1000:
                    if not scope and any(f['end']>f['start'] for f in files):
                        raise ValueError('AI 待处理批次达到 1000，暂缓读取，进度已保留。请检查模型或重试。')
                captured=[]
                for f in files:
                    raw = base64.b64decode(f.pop('content'))
                    lines += raw.count(b'\n')
                    size += len(raw)
                    f['lines'] = raw.count(b'\n')
                    count,fresh,groups,ids=ingest(c,s,f,raw,zone,scope,rid)
                    f['hits']=count
                    hits+=count
                    added+=fresh
                    new.update(groups)
                    captured.extend(ids)
                    if raw and not scope and s.get('triage') and not s.get('demo'):
                        queued += enqueue(c,s,rid,f['name'],screen_lines(sid,f,raw))
                    c.execute('insert or replace into positions values(?,?,?,?)',(sid,scope,f['key'],pack(f)))
                evidence.finish(c,s,captured)
                c.execute("""update scans set state='完成',files=?,bytes=?,lines=?,hits=?,added=? where id=?""",
                          (pack(files),size,lines,hits,added,rid))
            return dict(id=rid,queued=queued,lines=lines,hits=hits,added=added,more=any(f['size']>f['end'] for f in files),issues=sorted(new))
        except Exception as exc:
            with db() as c:
                c.execute("update scans set state='失败',error=? where id=?",(mask(str(exc))[:350],rid))
            raise ValueError(str(exc)[:350]) from exc
    finally:
        lock.release()

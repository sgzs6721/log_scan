import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import threading
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from .batches import enqueue, mark_recurrence
from .store import HOME, LOCAL, config, db, now, pack, rows

reader = Path(__file__).with_name('reader.py')
locks = {}
stamp = re.compile(r'\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:?\d\d)?|\d{2}/[A-Za-z]{3}/\d{4}:\d\d:\d\d:\d\d [+-]\d{4}')
failure = re.compile(r'(?i)\b(?:fatal|critical|panic|error|severe|uncaught|unhandledrejection|traceback|failed|timeout|\w*(?:Exception|Error))\b|异常|报错|失败|超时|崩溃')
warning = re.compile(r'(?i)\bwarn(?:ing)?\b|警告|告警')
http = re.compile(r'(?:HTTP/[\d.]+["\s]+|status(?:Code)?["\s:=]+)([45]\d\d)\b',re.I)
sensitive = re.compile(r'''(?ix)(["']?\b(?:password|passwd|pwd|secret|access[_-]?token|refresh[_-]?token|token|api[_-]?key|session(?:id)?|authorization|cookie|set-cookie|x-api-key|身份证|手机号)["']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\r\n]+)''')


def mask(s):
    s = sensitive.sub(r'\1***',s)
    s = re.sub(r'(?i)bearer\s+\S+|sk-[\w-]{8,}|adv_[\w-]{43}|[\w.+-]{1,128}@[\w.-]{1,255}\.\w+|(?<!\d)1[3-9]\d{9}(?!\d)|\b\d{17}[\dX]\b|(?<=://)[^/\s]+:[^/\s]+@','***',s)
    return re.sub(r'(?<=\?)\S+', '***', s)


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


def parse_line(line, zone, fallback, include_info=False):
    message, prefix = line, ''
    if line.startswith('{'):
        try:
            obj = json.loads(line)
            prefix = str(obj.get('level') or obj.get('severity') or '')
            message = str(obj.get('message') or obj.get('msg') or obj.get('error') or line)
            raw = obj.get('timestamp') or obj.get('time') or obj.get('ts')
            if isinstance(raw,(int,float)):
                fallback = int(raw/1000 if raw>1e11 else raw)
        except (ValueError, AttributeError, OverflowError):
            pass
    t = stamp.search(line[:2048])
    if t:
        val = t[0]
        try:
            date = datetime.strptime(val,'%d/%b/%Y:%H:%M:%S %z') if '/' in val else datetime.fromisoformat(val)
            fallback = int((date if date.tzinfo else date.replace(tzinfo=zone)).timestamp())
        except (ValueError,OverflowError):
            pass
        if message == line:
            message = line[t.end():].lstrip('] -')
    code = http.search(line)
    check = prefix+' '+message
    if failure.search(check) or (code and code[1][0]=='5'):
        level = 'ERROR'
    elif warning.search(check) or code:
        level = 'WARN'
    elif include_info:
        level = 'INFO'
    else:
        return None
    title = mask(re.sub(r'^\[?(?:ERROR|FATAL|WARN(?:ING)?|CRITICAL)\b[\] :|-]*','',message,flags=re.I))[:200] or level
    if code:
        route = re.search(r'(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD) [^? "]+',line)
        title = 'HTTP '+code[1]+' '+(mask(route[0]) if route else title)
    return level,title,fallback


def entries(raw, offset, zone, scope, warn):
    pending = None
    for data in raw.split(b'\n')[:-1]:
        line = data[:32768].decode('utf-8','replace').rstrip('\r')
        if pending and re.match(r'^(?:\s+|Caused by:|Suppressed:|\.\.\. )',line) and not stamp.match(line.lstrip()):
            if len(pending[4]) < 6000:
                pending[4] += '\n'+mask(line)[:2048]
        else:
            if pending:
                yield pending
            pending = None
            parsed = parse_line(line.strip(),zone,None)
            if parsed:
                level,title,ts = parsed
                if ts is not None and not 0 <= ts <= 253402214400:
                    ts = None
                if (warn or level=='ERROR') and (not scope or (ts and datetime.fromtimestamp(ts,zone).date().isoformat()==scope)):
                    pending = [level,title,ts if ts is not None else now(),offset,mask(line)[:4096],hashlib.sha256(data).hexdigest()]
        offset += len(data)+1
    if pending:
        yield pending


def fingerprint(sid, level, title):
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
    for data in raw.split(b'\n')[:-1]:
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
                for f in files:
                    raw = base64.b64decode(f.pop('content'))
                    lines += raw.count(b'\n')
                    size += len(raw)
                    f['lines'] = raw.count(b'\n')
                    f['hits'] = 0
                    for level,title,ts,offset,sample,content_hash in entries(raw,f['start'],zone,scope,s['warn']):
                        hits += 1
                        f['hits'] += 1
                        iid = fingerprint(sid,level,title)
                        eid = digest(sid, f['key'], offset, sample.split('\n')[0] if s.get('demo') else content_hash)
                        if record_event(c,sid,rid,iid,eid,level,title,ts,f['name'],offset,sample):
                            added += 1
                            new.add(iid)
                            if not scope and s.get('triage'):
                                mark_recurrence(c,iid,rid,ts)
                    if raw and not scope and s.get('triage') and not s.get('demo'):
                        queued += enqueue(c,s,rid,f['name'],screen_lines(sid,f,raw))
                    c.execute('insert or replace into positions values(?,?,?,?)',(sid,scope,f['key'],pack(f)))
                c.execute("""update scans set state='完成',files=?,bytes=?,lines=?,hits=?,added=? where id=?""",
                          (pack(files),size,lines,hits,added,rid))
            return dict(id=rid,queued=queued,lines=lines,hits=hits,added=added,more=any(f['size']>f['end'] for f in files),issues=sorted(new))
        except Exception as exc:
            with db() as c:
                c.execute("update scans set state='失败',error=? where id=?",(mask(str(exc))[:350],rid))
            raise ValueError(str(exc)[:350]) from exc
    finally:
        lock.release()

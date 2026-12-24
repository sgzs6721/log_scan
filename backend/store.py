from contextlib import contextmanager
from pathlib import Path
import json
import os
import sqlite3
import time
from cryptography.fernet import Fernet

HOME = Path(os.getenv('LOGSCAN_DATA','data')).resolve()
HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
LOCAL = HOME/'logs'
LOCAL.mkdir(exist_ok=True)
keyfile = HOME/'secret.key'
if not keyfile.exists():
    with open(os.open(keyfile, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as f:
        f.write(Fernet.generate_key())
vault = Fernet(keyfile.read_bytes())


def now():
    return int(time.time())


def pack(obj):
    return json.dumps(obj, ensure_ascii=False)


@contextmanager
def db():
    c = sqlite3.connect(HOME/'logs.sqlite',timeout=15)
    c.row_factory = sqlite3.Row
    try:
        with c:
            yield c
    finally:
        c.close()


def rows(c, sql, *args):
    return [dict(r) for r in c.execute(sql, args)]


def one(c, sql, *args):
    item = c.execute(sql,args).fetchone()
    if not item:
        raise ValueError('记录不存在，请刷新')
    return dict(item)


def init():
    with db() as c:
        c.executescript("""
        pragma journal_mode=WAL;
        create table if not exists config(id text primary key, kind text, body text, secret text);
        create table if not exists positions(source text, scope text, filekey text, body text,
          primary key(source,scope,filekey));
        create table if not exists scans(id integer primary key, source text, ts integer, scope text,
          path text, files text default '[]', bytes integer default 0, lines integer default 0,
          hits integer default 0, added integer default 0, state text default '读取中', error text default '');
        create index if not exists scans_source on scans(source,ts);
        create table if not exists issues(id text primary key, source text, level text, title text,
          first integer, last integer, amount integer, status text default '待处理', note text default '');
        create table if not exists events(id text primary key, issue text, ts integer,
          file text, offset integer, sample text, scan integer);
        create index if not exists events_time on events(ts);
        create index if not exists byissue on events(issue,ts);
        create table if not exists signals(
          seq integer primary key, eid text unique, source text, project text, ts integer,
          request text, trace text, endpoint text, category text, body text);
        create index if not exists signal_source on signals(source,seq);
        create index if not exists signal_file on signals(source,json_extract(body,'$.file'),json_extract(body,'$.offset'));
        create index if not exists signal_req on signals(source,request,ts);
        create index if not exists signal_trace on signals(project,trace,ts);
        create index if not exists signal_endpoint on signals(source,endpoint,ts);
        create index if not exists signal_side on signals(project,category,ts);
        create table if not exists issue_alias(fingerprint text primary key, issue text);
        create table if not exists event_context(eid text primary key, body text);
        create table if not exists log_tail(source text, scope text, filekey text, generation integer,
          end integer, eid text, primary key(source,scope,filekey));
        create table if not exists analysis(id integer primary key, issue text, ts integer,
          model text, result text, evidence text, state text);
        create table if not exists tasks(id integer primary key, issue text, ts integer, url text, remote text,
          state text, deployment text, detail text, payload text);
        create table if not exists audit(id integer primary key, ts integer, action text, detail text);
        create table if not exists batches(
          id integer primary key, source text not null, scan integer not null, data blob,
          state text default '待筛选', due integer default 0, attempts integer default 0,
          detail text default '', updated integer not null, provider text not null, route text not null);
        create index if not exists batch_due on batches(state,due,id);
        create index if not exists batch_source on batches(source,scan);
        create index if not exists task_issue on tasks(issue,id);
        create table if not exists tracking(
          task integer primary key, source text not null, route text not null, due integer default 0,
          attempts integer default 0, error text default '', deployed integer, baseline integer,
          verified integer, recurrence integer);
        create index if not exists track_due on tracking(due);
        update batches set state='待筛选' where state='筛选中';
        update scans set state='中断',error='进程退出，未推进游标' where state='读取中';
        update tasks set state='需核对' where state='提交中';
        """)


def audit(c, action, detail):
    c.execute('insert into audit(ts,action,detail) values(?,?,?)',(now(),action,detail))


def config(c, key, kind=None, private=False):
    r = one(c,'select * from config where id=?', key)
    if kind and r['kind'] != kind:
        raise ValueError('配置类型不匹配')
    return expand(r, private)


def expand(r, private=False):
    result = dict(json.loads(r['body']), id=r['id'], kind=r['kind'], hasKey=bool(r['secret']))
    if private and r['secret']:
        result['secret'] = vault.decrypt(r['secret']).decode()
    return result


def save(c, key, kind, body, secret=''):
    enc = vault.encrypt(secret.encode()) if secret else None
    c.execute('insert or replace into config values(?,?,?,?)',(key,kind,pack(body),enc))

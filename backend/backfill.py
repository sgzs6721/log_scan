"""Rebuild evidence from existing files without advancing cursors or dispatching jobs."""
import argparse
import base64
import json
from zoneinfo import ZoneInfo

from . import evidence
from .scan import fetch, fingerprint, ingest
from .store import audit, config, db, pack


def label_history(c,sid):
    # Keep issue IDs, decisions, analysis and tasks. Only alias unambiguous groups.
    renamed=0
    for iid,level,amount,title in c.execute("""select id,level,amount,title from issues
        where source=? and title like 'HTTP % request completed'""",(sid,)).fetchall():
        found=c.execute("""select x.body from events e left join event_context x on x.eid=e.id
                           where e.issue=?""",(iid,)).fetchall()
        if len(found)!=amount or not all(row[0] for row in found):
            continue
        labels={evidence.title_for(json.loads(row[0])['data'],title) for row in found}
        if len(labels)!=1 or title in labels:
            continue
        label=labels.pop()
        key=fingerprint(sid,level,label)
        if c.execute('select 1 from issues where id=?',(key,)).fetchone():
            continue
        if c.execute('insert or ignore into issue_alias values(?,?)',(key,iid)).rowcount:
            c.execute('update issues set title=? where id=?',(label,iid))
            renamed+=1
    return renamed


def rebuild(sid):
    with db() as c:
        s=config(c,sid,'source')
        server=config(c,s['server'],'server')
    if s.get('demo') or not s['enabled']:
        raise ValueError('请选择已启用的正式日志源')
    files=fetch(s,server,{},8*1024*1024)
    ids=[]
    with db() as c:
        c.execute('begin immediate')
        if s!=config(c,sid) or server!=config(c,s['server']):
            raise ValueError('读取期间配置发生变化')
        for f in files:
            raw=base64.b64decode(f.pop('content'))
            ids.extend(ingest(c,s,f,raw,ZoneInfo(s['zone']),'',None,backfill=True)[3])
        evidence.finish(c,s,ids)
        report=dict(matched=len(ids),renamed=label_history(c,sid),more=any(f['end']<f['size'] for f in files))
        audit(c,'补全历史异常上下文',sid+' · '+pack(report))
        return report


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source')
    print(pack(rebuild(parser.parse_args().source)))

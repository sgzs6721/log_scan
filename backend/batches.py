"""Durable, masked input for screening. Enqueued in the cursor transaction."""
import json

from .store import audit, config, now, pack, vault


def destination(c, source):
    if not source.get('fix'):
        return ''
    project = config(c, source['project'], 'project')
    auto = config(c, 'auto', 'auto')
    return pack([auto['url'], auto.get('keyId') or auto['username'], project['remote'], sorted(source['repos']),
                 source.get('fixAgent', True), source.get('deployVersion', '')])


def provider_key(c, source):
    provider = config(c, source['provider'], 'provider')
    return pack([provider['id'], provider['url'], provider['model'], provider['engine']])


def enqueue(c, source, rid, file, lines):
    provider = provider_key(c, source)
    route = destination(c, source)
    batch = []
    size = count = 0

    def flush():
        data = pack(dict(file=file, lines=batch)).encode()
        c.execute('''insert into batches(source,scan,data,updated,provider,route,due)
                     values(?,?,?,?,?,?,?)''', (source['id'], rid, vault.encrypt(data), now(), provider, route, now()))

    for line in lines:
        length = len(line['text'])
        if batch and (size + length > 16000 or len(batch) >= 100):
            flush()
            count += 1
            batch = []
            size = 0
        batch.append(line)
        size += length
    if batch:
        flush()
        count += 1
    return count


def deployment_seen(c, task, deployment):
    if not deployment or deployment.get('status') != 'SUCCEEDED':
        return
    c.execute('''update tracking set deployed=?,baseline=coalesce(
        (select max(id) from scans where source=tracking.source and scope=''),0),
        due=null,attempts=0,error='' where task=? and deployed is null''', (now(), task))


def mark_recurrence(c, iid, rid, ts):
    # Reopening a known error does not depend on a second model confirming it.
    changed = c.execute("""update tracking set recurrence=? where task=(
        select max(id) from tasks where issue=?) and recurrence is null and baseline<? and deployed<=?
        and exists(select 1 from scans where id=? and scope='')
        and exists(select 1 from issues where id=? and status!='已忽略')""",
        (now(),iid,rid,ts,rid,iid)).rowcount
    if changed:
        c.execute("update issues set status='待处理' where id=?",(iid,))
        audit(c,'发布后复发',iid)


def observe(c, source):
    """Only a completed incremental read after the window can end observation."""
    if not source.get('triage') or not source['enabled']:
        return
    sid = source['id']
    last = c.execute("select * from scans where source=? and scope='' order by id desc limit 1", (sid,)).fetchone()
    if not last or last['state'] != '完成' or any(f['end'] < f['size'] for f in json.loads(last['files'])):
        return
    for item in c.execute('''select t.task,t.baseline,t.deployed,k.issue from tracking t
            join tasks k on k.id=t.task where t.source=? and t.verified is null and t.recurrence is null
            and t.deployed is not null and t.deployed+?<=? and t.baseline<?
            and exists(select 1 from scans r where r.source=t.source and r.scope='' and r.id>t.baseline
                       and r.state='完成' and r.lines>0)
            and not exists(select 1 from tasks x where x.issue=k.issue and x.id>k.id)
            and not exists(select 1 from batches b where b.source=t.source and b.scan>t.baseline
                           and b.state!='完成')''', (sid, source.get('watchMinutes', 60)*60, last['ts'], last['id'])):
        c.execute('update tracking set verified=? where task=?', (now(), item['task']))
        c.execute("update issues set status='已解决' where id=? and status='处理中'", (item['issue'],))

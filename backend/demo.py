import os
import random
from datetime import datetime
from zoneinfo import ZoneInfo

from .scan import scan
from .store import HOME, db, now, save

DATA = [
    ('订单服务','后端','SQLTimeoutException: Database connection timed out','Slow query detected in OrderRepository.findAll'),
    ('商城 Web','前端',"TypeError: Cannot read properties of undefined (reading 'id')",'Resource preload timeout warning'),
    ('用户中心','后端','RedisConnectionException: Connection refused','Token expires in 30 seconds'),
    ('支付网关','后端','PaymentException: Invalid signature','Upstream response time exceeded threshold'),
    ('运营后台','前端','ChunkLoadError: Loading chunk failed','Deprecated API called in dashboard.vue')]


def seed_issue_preview(directory):
    from .integrations import diagnose

    file = directory/'sample0.log'
    end = now()
    zone = ZoneInfo('Asia/Shanghai')
    with file.open('w') as out:
        for age, count, message in [
            (70000, 2, 'WARN HTTP 404 request completed'),
            (65000, 4, 'WARN HTTP 409 request completed'),
            (32000, 4, 'ERROR automation task failed'),
            (31000, 1, 'ERROR HTTP 502 request completed'),
            (29000, 1, 'WARN HTTP 403 request completed'),
            (60, 220, 'WARN HTTP 401 request completed'),
        ]:
            for n in reversed(range(count)):
                ts = datetime.fromtimestamp(end-age-n, zone)
                out.write(f'{ts:%Y-%m-%d %H:%M:%S} {message}\n')
    with db() as c:
        save(c,'demo0','project',dict(name='Ai 开发',demo=True,remote=''))
        save(c,'sample0','source',dict(name='后端应用日志',side='后端',server='local',project='demo0',enabled=True,
             path=str(directory),mode='exact',pattern=file.name,warn=True,zone='Asia/Shanghai',limit=512,
             provider='',repos=[],interval=0,demo=True,auto=False))
    scan('sample0')
    with db() as c:
        c.execute("update issues set status='已忽略' where source='sample0' and title like 'HTTP 404 %'")
        iid = c.execute("select id from issues where source='sample0' and title like 'HTTP 401 %'").fetchone()[0]
        c.execute("update issues set status='处理中' where id=?", (iid,))
    diagnose(iid)


def seed():
    with db() as c:
        if not c.execute("select id from config where id='local'").fetchone():
            save(c,'local','server',dict(name='本机',host='127.0.0.1'))
        if c.execute("select id from config where id='demo0'").fetchone():
            return
    directory = HOME/'examples'
    directory.mkdir(exist_ok=True)
    if os.getenv('AUTODEV_PREVIEW') == '1':
        return seed_issue_preview(directory)
    rng = random.Random(733)
    zone = ZoneInfo('Asia/Shanghai')
    end = now()
    trend = [16,25,21,26,15,17,29,27,48,40,31,38,28,25,30,21,36,31,54,44,50,78,61,39,
             45,32,28,36,29,20,17,23,21,35,29,48,42,66,54,41,47,31,36,27,21,30,27,39]
    for n,(name,side,err,warn) in enumerate(DATA):
        pid,sid = 'demo'+str(n),'sample'+str(n)
        file = directory/(sid+'.log')
        with file.open('w') as out:
            def line(ts,txt):
                out.write(datetime.fromtimestamp(ts,zone).strftime('%Y-%m-%d %H:%M:%S')+' '+txt+'\n')
            for j,v in enumerate(trend):
                for k in range(round(v*[.41,.24,.17,.11,.07][n])):
                    ts=end-86400+j*1800+rng.randint(0,1430)
                    line(ts,('ERROR '+err) if rng.random()<(.30+j%5*.055) else 'WARN '+warn)
                    if k%2==0:
                        line(ts,'INFO Health check OK')
            line(end-330-n*90,'WARN '+warn)
            line(end-12-n*83,'ERROR '+err)
        with db() as c:
            save(c,pid,'project',dict(name=name,demo=True,remote=''))
            save(c,sid,'source',dict(name=side+'应用日志',side=side,server='local',project=pid,enabled=True,
                 path=str(directory),mode='exact',pattern=file.name,warn=True,zone='Asia/Shanghai',limit=512,
                 provider='',repos=[],interval=0,demo=True,auto=False))
        scan(sid)
        with db() as c:
            if n in (1,3):
                c.execute("update issues set status='处理中' where source=? and level='ERROR'",(sid,))

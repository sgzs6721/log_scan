"""Optional same-host evidence. Never infer causation from timestamps."""
import json
import os
import re
from functools import lru_cache
from pathlib import Path

SNAPSHOT=Path('/run/logscan-orbit-view/context.json')
ACTIONS={'Starting':'正在启动','Started':'启动完成','Stopping':'正在停止','Stopped':'已停止'}


@lru_cache(maxsize=1)
def read_snapshot(path,mtime):
    with path.open('rb') as stream:
        records=json.loads(stream.read(128*1024))
    if not isinstance(records,list):
        return []
    valid=[]
    for row in records[:1000]:
        if not isinstance(row,list) or len(row)!=4:
            continue
        ts,code,no,offset=row
        if type(ts)!=int or type(offset)!=int or not isinstance(code,str) or not isinstance(no,str):
            continue
        if code in ACTIONS and not no or (re.fullmatch(r'DP-\d{8}-\d{6}-[a-zA-Z0-9]{4}',no)
                                      and re.fullmatch(r'5\d\d|200|refused',code)):
            valid.append(row)
    return valid


def is_progress(data):
    return (data['source']==os.getenv('LOGSCAN_ORBIT_SOURCE') and data.get('route') in
            ('/api/tasks/:id/deployment','/api/external/tasks/:id/deployment')
            and data.get('method')=='GET')


def related(data):
    if not is_progress(data) or data.get('status',0)<500:
        return {}
    try:
        records=read_snapshot(SNAPSHOT,SNAPSHOT.stat().st_mtime_ns)
    except (OSError,ValueError,RecursionError):
        return {}
    matches={no for ts,code,no,_ in records if no and code!='200' and abs(ts-data['ts'])<=2}
    result={}
    for ts,code,no,offset in records:
        dt=ts-data['ts']
        common=dict(ts=ts,source='orbit-context',service='Orbit Deploy',offset=offset)
        if code in ACTIONS and -30<=dt<=60:
            v=dict(common,file='systemd',category='系统',relation='同期变更',message=ACTIONS[code])
        elif no in matches and (abs(dt)<=2 or (code=='200' and 0<dt<=120)):
            failed=code=='refused'
            v=dict(common,file='nginx/error.log' if failed else 'nginx/access.log',category='网关',
                   relation='同期网关',deployNo=no,method='GET',route='/api/open/projects/:project/deployments/:id',
                   message='Connection refused' if failed else '查询部署进度')
            if not failed:
                v['status']=int(code)
        else:
            continue
        result[f'orbit-{ts}-{code}-{no}']=v
        if len(result)>=12:
            break
    return result

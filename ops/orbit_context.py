"""Fixed HK allowlist. Emit no raw text, headers, client data or free-form fields."""
import json
import os
from pathlib import Path
import re
import subprocess
from datetime import datetime
from zoneinfo import ZoneInfo

ROOT = Path('/run/logscan-orbit')
ZONE = ZoneInfo('Asia/Shanghai')


def gateway(path, is_error, project, port):
    route = re.compile(rb'GET /api/open/projects/'+re.escape(project.encode('ascii'))+
                       rb'/deployments/(DP-\d{8}-\d{6}-[A-Za-z0-9]{4}) HTTP/[\d.]+"')
    upstream = f'upstream: "http://127.0.0.1:{port}/'.encode('ascii')
    with path.open('rb') as stream:
        stream.seek(max(0,os.fstat(stream.fileno()).st_size-8*1024*1024))
        while True:
            offset=stream.tell()
            line=stream.readline(65536)
            if not line:
                return
            match=route.search(line)
            if not match:
                continue
            try:
                if is_error:
                    if b'connect() failed (111: Connection refused)' not in line or upstream not in line:
                        continue
                    ts=datetime.strptime(line[:19].decode('ascii'),'%Y/%m/%d %H:%M:%S').replace(tzinfo=ZONE)
                    code='refused'
                else:
                    status=line[match.end():].split(None,1)[0]
                    if not re.fullmatch(rb'5\d\d|200',status):
                        continue
                    ts=datetime.strptime(line.split(b'[',1)[1].split(b']',1)[0].decode('ascii'),'%d/%b/%Y:%H:%M:%S %z')
                    code=status.decode('ascii')
            except (ValueError,IndexError):
                continue
            yield [int(ts.timestamp()),code,match[1].decode('ascii'),offset]


def restarts(unit):
    output=subprocess.check_output(['journalctl','--no-pager','-q','--since','48 hours ago','-n','1000',
                                    '-o','short-unix','_PID=1','UNIT='+unit],timeout=12)
    for line in output.decode('utf8','replace').splitlines():
        match=re.match(r'^(\d+)\.\d+ \S+ systemd\[1\]: (Stopping|Starting|Started|Stopped) '+re.escape(unit)+r'\b',line)
        if match:
            yield [int(match[1]),match[2],'',0]


def snapshot(access,errors,changes):
    rows=list(changes)
    last={}
    for record in access:
        ts,status,deploy,_=record
        if status!='200':
            rows.append(record)
            last[deploy]=ts
        elif deploy in last and ts-last.pop(deploy)<=120:
            rows.append(record)
    rows.extend(errors)
    # journalctl is already chronological. Keep that order for same-second transitions.
    return sorted(rows,key=lambda row:row[0])[-1000:]


if __name__=='__main__':
    project=os.environ['ORBIT_PROJECT']
    unit=os.environ['ORBIT_UNIT']
    port=int(os.environ['ORBIT_PORT'])
    events=snapshot(gateway(Path('/var/log/nginx/access.log'),False,project,port),
                    gateway(Path('/var/log/nginx/error.log'),True,project,port),restarts(unit))
    output=ROOT/'context.tmp'
    output.write_text(json.dumps(events))
    output.replace(ROOT/'context.json')

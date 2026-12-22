"""Exercise an installed DSH against a loopback-only Chat Completions fixture."""
import json
import os
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))

class Model(BaseHTTPRequestHandler):
    def do_POST(self):
        assert self.path == '/v1/chat/completions'
        data=json.loads(self.rfile.read(int(self.headers['content-length'])))
        assert data['model']=='fixture-model'
        self.send_response(200)
        self.send_header('Content-Type','text/event-stream')
        self.end_headers()
        for delta,reason in [({'role':'assistant','content':'DIAGNOSIS_OK'},None),({},'stop')]:
            msg=dict(id='fake',object='chat.completion.chunk',created=1,model='fixture-model',
                choices=[dict(index=0,delta=delta,finish_reason=reason)])
            self.wfile.write(('data: '+json.dumps(msg)+'\n\n').encode())
        self.wfile.write(b'data: [DONE]\n\n')

with tempfile.TemporaryDirectory() as tmp:
    os.environ['LOGSCAN_DATA']=tmp
    from backend.integrations import ask
    fake=ThreadingHTTPServer(('127.0.0.1',0),Model)
    threading.Thread(target=fake.serve_forever,daemon=True).start()
    result=ask(dict(url='http://127.0.0.1:%d/v1'%fake.server_port,secret='fake-key',model='fixture-model',engine='dsh'),'Reply DIAGNOSIS_OK without using tools.')
    assert 'DIAGNOSIS_OK' in result,result
    print('DSH PASS',result[:200])

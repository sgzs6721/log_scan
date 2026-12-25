"""Run with Python that has Playwright installed. No external endpoints or user data."""
import json
import os
import socket
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from playwright.sync_api import sync_playwright

tasks=[]
class Fake(BaseHTTPRequestHandler):
    def do_POST(self):
        data=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path=='/api/auth/login':
            return self.send_json({},True)
        if self.path=='/v1/chat/completions':
            assert 'supersecret' not in str(data)
            prompt=data['messages'][-1]['content']
            if '逐条检查新增日志' in prompt:
                assert '订单金额' in prompt and 'Spring Boot' in prompt
                assert '重复支付' in prompt and 'duplicate charge' in prompt
                result=dict(findings=[dict(line=1,severity='ERROR',title='double charge',cause='double write',
                                           fix='ensure idempotence',test='test duplicate order',repair=True)])
                return self.send_json(dict(choices=[dict(message=dict(content=json.dumps(result)))]))
            return self.send_json(dict(choices=[dict(message=dict(content='模拟根因：返回字段缺失'))]))
        assert self.path=='/api/tasks' and self.headers['Cookie']=='autodev_session=test'
        assert data['execution']['completion']=='confirm' and data['execution']['autoDeploy']
        assert data['repositoryIds']==['r1']
        tasks.append(data)
        self.send_json(dict(id='fakeid' if len(tasks)==1 else 'autoid',status='queued'))

    def do_GET(self):
        if self.path=='/v1/models':
            return self.send_json(dict(data=[dict(id='test-model')]))
        assert self.headers['Cookie']=='autodev_session=test'
        routes={'/api/projects?view=list':[dict(id='proj',name='订单测试',repositories=[dict(id='r1',name='Java 后端')],deployment=dict(name='QA',version='v1',environment='test'))],
            '/api/task-options':dict(suppliers=[],dshConfigured=True,activeAiSupplierId='')}
        if tasks:
            routes.update({'/api/tasks/fakeid?view=page':dict(tasks[0],status='success',deploymentNo='D-123'),
                           '/api/tasks/fakeid/deployment':dict(progress=100,status='success',deployNo='D-123')})
        self.send_json(routes[self.path])

    def send_json(self,body,login=False):
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        if login:
            self.send_header('Set-Cookie','autodev_session=test; Path=/api; HttpOnly')
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())


def test_browser(p,base,remote,directory):
    p.set_default_timeout(4800)
    errors=[]
    p.on('pageerror',lambda e:errors.append(str(e)))
    p.goto(base)
    def click(label):
        p.get_by_role('button',name=label,exact=True).first.click()
    def theme(name, change=False):
        button = p.get_by_role('button', name=name+'模式', exact=True)
        if change:
            button.click()
        p.locator('header .themeSwitch[aria-busy="false"] button[aria-pressed="true"][aria-label="'+name+'模式"]').wait_for()
        assert p.locator('html').get_attribute('data-theme') == ('light' if name=='浅色' else 'dark')
    def field(label,text):
        p.get_by_label(label,exact=True).first.fill(text)
    def select(label,val):
        p.get_by_role('combobox',name=label,exact=True).first.select_option(val)
    def save():
        click('保存配置')
        p.locator('dialog').wait_for(state='hidden')
        p.wait_for_timeout(120)
    field('用户名','admin')
    field('密码','admin-test-password')
    click('登录')
    theme('深色')
    theme('浅色',True)
    p.reload()
    theme('浅色')
    click('用户管理')
    click('新增用户')
    field('用户名','observer')
    assert p.get_by_label('初始密码',exact=True).get_attribute('minlength')=='8'
    field('初始密码','abcde123')
    field('确认初始密码','test-password-other')
    p.get_by_role('dialog').get_by_role('button',name='新增用户').click()
    p.get_by_text('两次输入的密码不一致').wait_for()
    field('确认初始密码','abcde123')
    p.get_by_role('dialog').get_by_role('button',name='新增用户').click()
    p.get_by_text('待改密',exact=True).wait_for()
    for width in [1440,1024,768,375,320]:
        p.set_viewport_size({'width':width,'height':940})
        assert p.evaluate('document.body.scrollWidth')==width
    p.get_by_role('main').get_by_role('button',name='退出登录').click()
    field('用户名','observer')
    field('密码','abcde123')
    click('登录')
    p.get_by_text('首次登录，请修改密码').wait_for()
    field('当前密码','abcde123')
    field('新密码','abcde234')
    field('确认新密码','abcde234')
    click('保存新密码')
    p.get_by_text('密码已修改，请用新密码登录').wait_for()
    field('用户名','observer')
    field('密码','abcde234')
    click('登录')
    p.get_by_text('可查看所有项目的监控、异常详情和读取记录').wait_for()
    theme('深色')
    theme('浅色', True)
    theme('深色', True)
    assert not p.get_by_text('新增用户').count()
    click('导航')
    click('监控概览')
    click('查看详情')
    p.get_by_text('诊断记录',exact=True).wait_for()
    assert not p.get_by_text('开始分析').count()
    click('关闭')
    click('导航')
    click('退出登录')
    field('用户名','admin')
    field('密码','admin-test-password')
    click('登录')
    theme('浅色')
    print('PASS: cross-account theme isolation, refresh and 8-character passwords')
    print('PASS: account creation, mobile login, password change and read-only account')
    for width in [1440,1024,768,375,320]:
        p.set_viewport_size({'width':width,'height':940})
        p.wait_for_selector('.ring')
        assert p.evaluate('document.body.scrollWidth')==width
    click('AI 分析')
    click('开始分析')
    p.get_by_text('演示诊断',exact=False).wait_for()
    click('关闭')
    p.set_viewport_size({'width':1360,'height':900})
    select('工作区','real')
    click('AI 设置')
    click('添加AI 供应商')
    field('AI 供应商名称','测试直连')
    field('OpenAI 兼容接口地址',remote+'/v1')
    field('API Key','fake-key')
    click('拉取模型')
    select('可用模型','test-model')
    click('测试连接')
    p.get_by_text('模型调用成功').wait_for()
    save()
    click('自动化集成')
    click('添加AutoDev 连接')
    field('AutoDev 站点地址',remote)
    select('认证方式','account')
    field('账号','demo')
    field('密码','pwd')
    click('测试连接')
    p.get_by_text('已连接，可访问 1 个项目').wait_for()
    save()
    click('项目管理')
    click('添加项目')
    field('项目名称','系统测试')
    field('技术栈','Spring Boot')
    field('项目 AI 分析指令','核对订单金额')
    click('加载 AutoDev 项目与组件')
    select('AutoDev 项目','proj')
    save()
    click('日志源')
    field('日志源名称','后端')
    field('日志目录',directory)
    field('文件名规则','app.log')
    click('添加日志')
    select('匹配方式 2','glob')
    field('文件名规则 2','*.log')
    click('添加日志')
    field('文件名规则 3','unused.log')
    click('测试匹配')
    p.get_by_text('未匹配到文件 · unused.log',exact=False).wait_for()
    p.get_by_text('匹配到 2 个文件',exact=False).wait_for()
    click('删除第 3 条规则')
    for width in (320,375,1360):
        p.set_viewport_size({'width':width,'height':900})
        assert p.locator('dialog .body').evaluate('el=>el.scrollWidth<=el.clientWidth')

    click('加载 AutoDev 项目与组件')
    p.get_by_text('Java 后端',exact=True).click()
    click('测试匹配')
    p.get_by_text('app.log ·',exact=False).wait_for()
    save()
    p.get_by_text('app.log、*.log',exact=False).wait_for()
    click('编辑')
    assert p.get_by_label('文件名规则 2').input_value()=='*.log'
    assert p.get_by_label('匹配方式 2').input_value()=='glob'
    click('关闭')
    print('PASS: add, remove, preview and reopen multiple rules')
    click('读取')
    click('开始读取')
    p.get_by_text('新增 1',exact=False).wait_for()
    click('继续读取')
    p.get_by_text('新增 0',exact=False).wait_for()
    click('关闭')
    click('监控概览')
    click('AI 分析')
    p.get_by_text('15 秒后，同一方法和路径出现成功响应').wait_for()
    assert 'GET /api/tasks/:id/deployment' in p.locator('.evidence').inner_text()
    assert '收到请求' in p.locator('.evidence').inner_text()
    for width in (320,375,1360):
        p.set_viewport_size({'width':width,'height':900})
        assert p.locator('dialog .body').evaluate('el=>el.scrollWidth<=el.clientWidth')
    p.locator('.rawSample summary').click()
    assert 'supersecret' not in p.locator('body').inner_text()
    print('PASS: request timeline, recovery, raw sample and mobile layout')
    click('开始分析')
    p.get_by_text('模拟根因',exact=False).wait_for()
    assert 'supersecret' not in p.locator('body').inner_text()
    click('发起修复')
    click('加载修复选项')
    p.get_by_text('审核推送后自动部署到',exact=False).click()
    click('预览任务')
    click('确认提交修复')
    click('同步进度')
    p.get_by_text('D-123',exact=False).wait_for()
    assert len(tasks)==1 and not errors,errors
    print('PASS: responsive UI, local source, incremental scans, redaction, model, AutoDev and deployment sync')

    click('项目管理')
    click('编辑')
    click('5 分钟')
    assert p.get_by_label('采集间隔（分钟）').input_value()=='5'
    field('采集间隔（分钟）','7')
    field('日志源 AI 分析指令','重点检查重复支付')
    p.get_by_label('AI 筛选全部新增日志').check()
    p.get_by_label('自动提交可修复问题到 AutoDev').check()
    click('加载 AutoDev 项目与组件')
    p.get_by_text('审核推送后自动部署到',exact=False).click()
    field('发布后观察时间（分钟）','15')
    for width in (320,375,1360):
        p.set_viewport_size({'width':width,'height':900})
        assert p.locator('dialog .body').evaluate('el=>el.scrollWidth<=el.clientWidth')
    save()
    p.get_by_text('每 7 分钟',exact=False).wait_for()
    p.get_by_text('下次采集',exact=False).wait_for()
    click('编辑')
    assert p.get_by_label('发布后观察时间（分钟）').input_value()=='15'
    assert p.get_by_label('自动提交可修复问题到 AutoDev').is_checked()
    click('关闭')
    # Simulate time elapsed since the previous scan, then let the scheduler work.
    import sqlite3
    with (Path(directory)/'extra.log').open('a') as stream:
        stream.write('INFO duplicate charge password=supersecret\n')
    with sqlite3.connect(Path(directory).parent/'logs.sqlite') as c:
        c.execute("update scans set ts=ts-500 where source not like 'sample%'")
    deadline=time.monotonic()+22
    while not len(tasks)>1 and time.monotonic()<deadline:
        time.sleep(.3)
    assert len(tasks)==2 and 'duplicate charge' in tasks[-1]['description'],len(tasks)
    assert 'supersecret' not in str(tasks)
    click('修复任务')
    click('刷新数据')
    p.get_by_text('double charge',exact=True).wait_for()
    assert not errors,errors
    print('PASS: scheduled incremental scan -> masked AI triage -> automatic AutoDev task')

    def expire_session():
        with sqlite3.connect(Path(directory).parent/'logs.sqlite') as c:
            c.execute('update sessions set expires=0')

    def expect_login():
        p.get_by_text('登录已失效，请重新登录',exact=True).wait_for()
        p.get_by_role('button',name='登录',exact=True).wait_for()
        assert not p.locator('main, dialog').count() and '#' not in p.url

    click('使用指南')
    p.get_by_role('dialog').wait_for()
    expire_session()
    p.evaluate("window.dispatchEvent(new Event('focus'))")
    expect_login()
    field('用户名','admin')
    field('密码','admin-test-password')
    click('登录')
    p.get_by_role('heading',name='监控概览',exact=True).wait_for()
    p.locator('nav button[title="异常分析"]').click()
    expire_session()
    click('刷新数据')
    expect_login()
    assert not errors,errors
    print('PASS: session expiry on focus and protected request returns to login')

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp, sync_playwright() as pw:
        fake=ThreadingHTTPServer(('127.0.0.1',0),Fake)
        threading.Thread(target=fake.serve_forever,daemon=True).start()
        with socket.socket() as sock:
            sock.bind(('127.0.0.1',0))
            port=sock.getsockname()[1]
        folder=Path(tmp)/'logs'
        folder.mkdir()
        (folder/'extra.log').write_text('INFO Additional file\n')
        t=int(time.time())-20
        lines=[]
        for key,code,ts in [('req-demo-a',502,t),('req-demo-b',200,t+15)]:
            attrs=dict(time=ts,reqId=key,pid=123,level=30)
            lines.extend([dict(**attrs,req=dict(method='GET',url='/api/tasks/123/deployment?token=supersecret'),msg='incoming request'),
                          dict(**attrs,res=dict(statusCode=code),msg='request completed',password='supersecret')])
        (folder/'app.log').write_text(''.join(json.dumps(v)+'\n' for v in lines))
        subprocess.run(['.venv/bin/python','-m','backend.auth'],env={**os.environ,'LOGSCAN_DATA':tmp},
                       input=b'admin-test-password\n',check=True)
        proc=subprocess.Popen(['.venv/bin/python','-m','backend'],env={**os.environ,'PORT':str(port),
            'LOGSCAN_DATA':tmp,'LOGSCAN_ROOT':str(folder)},stdout=subprocess.DEVNULL)
        try:
            b=pw.chromium.launch()
            p=b.new_page()
            time.sleep(1)
            try:
                test_browser(p,f'http://127.0.0.1:{port}',f'http://127.0.0.1:{fake.server_port}',str(folder))
            except Exception:
                print(p.locator('body').inner_text()[-750:])
                raise
        finally:
            proc.terminate()
            proc.wait()
            fake.shutdown()

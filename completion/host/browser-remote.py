# Browser run of the whole remote flow: owner on 127.0.0.1, "phone" in a separate browser via TLS on the machine's network address.
import subprocess,time,re,os,tempfile,socket,shutil,sys
from playwright.sync_api import sync_playwright
OUT=sys.argv[2]  # usage: browser-remote.py <this machine's network address> <folder for pictures>
R=os.path.abspath(os.path.join(os.path.dirname(__file__),'..','..')); home=tempfile.mkdtemp(prefix='aifu-'); T=tempfile.mkdtemp(prefix='aift-'); B=T+'/bin'; os.mkdir(B)
for n in('cloudflared','tailscale'): shutil.copy(R+'/test/host/fake-tunnel.mjs',B+'/'+n); os.chmod(B+'/'+n,0o755)
open(B+'/package.json','w').write('{"type":"module"}')
subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','2','-subj','/CN=test','-addext','subjectAltName=DNS:*.trycloudflare.com','-keyout',T+'/key.pem','-out',T+'/cert.pem'],capture_output=True,check=True)
ip=sys.argv[1]; s=socket.socket(); s.bind((ip,0)); port=s.getsockname()[1]; s.close(); open(T+'/port','w').write(str(port)); open(T+'/address','w').write(ip); s=socket.socket(); s.bind(('127.0.0.1',0)); rp=s.getsockname()[1]; s.close(); open(T+'/named-target','w').write(str(rp))
os.makedirs(home+'/secrets',mode=0o700); open(home+'/secrets/tunnel.token','w').write('eyJ'+os.urandom(40).hex())
drv=T+'/drive.ts'
open(drv,'w').write(f"""import {{HostManager}} from '{R}/src/host/manager.ts'; import {{pathsFor}} from '{R}/src/host/config.ts'; import {{send}} from '{R}/test/host/world.ts';
const h=new HostManager({{paths:pathsFor(),openBrowser:(u)=>console.log('OPEN '+u),internetProbe:async()=>true,remoteProbeMs:2000,probeRemote:async(u)=>{{const x=new URL(u);return (await send({{address:'{ip}',port:{port},tls:true,host:x.host,path:x.pathname+x.search}})).json;}},onExit:(c)=>process.exit(c)}}); process.on('SIGTERM',()=>void h.shutdown('t')); await h.start();""")
env={**os.environ,'AIF_HOME':home,'AIF_TEST_TUNNEL_DIR':T,'PATH':B+':'+os.environ['PATH']}
log=open(T+'/log','w'); pr=subprocess.Popen(['node','--no-warnings',drv],stdout=log,stderr=subprocess.STDOUT,env=env,cwd=R)
def grab(p):
    for _ in range(150):
        m=re.findall(p,open(T+'/log').read())
        if m: return m[-1]
        time.sleep(.2)
    print(open(T+'/log').read()); sys.exit(1)
errs=[]
with sync_playwright() as p:
    b=p.chromium.launch(); pg=b.new_context(viewport={'width':1280,'height':900}).new_page(); pg.on('pageerror',lambda e: errs.append(str(e))); pg.on('console',lambda m: errs.append(m.text) if m.type=='error' else None)
    pg.goto(grab(r'OPEN (\S+)')); pg.wait_for_selector('#setup'); pw='horse '+os.urandom(8).hex()
    for k,v in dict(orgName='Test Agency',userId='owner',password=pw,again=pw).items(): pg.fill(f'[name={k}]',v)
    pg.click('button[type=submit]'); pg.wait_for_selector('#go'); pg.click('#go'); pg.wait_for_selector('#loginform',timeout=60000)
    def login(q): q.fill('#orgId','test-agency'); q.fill('#userId','owner'); q.fill('#password',pw); q.click('#loginbtn'); q.wait_for_selector('.sidebar [data-route=host]',timeout=20000,state='attached')
    login(pg); pg.click('.sidebar [data-route=host]'); pg.wait_for_selector('#hostremote'); pg.click('input[value=cloudflare-named]'); pg.fill('[name=hostname]','aif-host.localhost'); pg.fill('[name=remotePort]',str(rp)); pg.click('#namedform button'); time.sleep(1); pg.click('#onform button'); pg.wait_for_selector('text=Tick the box'); pg.check('[name=understood]'); pg.click('#onform button')
    pg.wait_for_selector('#hosturl',timeout=20000); pg.wait_for_selector('text=Open in a new window',timeout=20000); url=pg.inner_text('#hosturl'); print('url',url)
    pg.fill('#pairform [name=name]','My phone'); pg.click('#pairform button'); pg.wait_for_selector('.host-code output'); code=pg.inner_text('.host-code output'); time.sleep(6); pg.screenshot(path=''+OUT+'/remote-1.png',full_page=True)
    b2=p.chromium.launch(args=[f'--host-resolver-rules=MAP aif-host.localhost {ip}:{port}']); ph=b2.new_context(viewport={'width':390,'height':780},ignore_https_errors=True,has_touch=True,is_mobile=True).new_page(); ph.on('pageerror',lambda e: errs.append('phone '+str(e)))
    ph.goto(url); ph.wait_for_selector('#pair'); print('redirected to',ph.url.split('/',3)[3]); ph.fill('#code','WRONG'); ph.click('button'); ph.wait_for_selector('.banner.err'); ph.screenshot(path=''+OUT+'/remote-2.png'); ph.fill('#code',code); ph.click('button'); ph.wait_for_selector('#loginform'); login(ph); ph.click('#hamb'); ph.click('.sidebar [data-route=host]'); ph.wait_for_selector('#hostremote'); time.sleep(1); ph.screenshot(path=''+OUT+'/remote-3.png',full_page=True)
    print('phone overflow',ph.evaluate('document.documentElement.scrollWidth-innerWidth'))
    pg.click('text=Turn off remote access now'); pg.wait_for_selector('text=Open AIF from another device'); time.sleep(6); print('phone after off:',ph.inner_text('[data-host=alert]')[:60],'|',ph.inner_text('#hostchip'),'|',ph.inner_text('#conn')); ph.screenshot(path=''+OUT+'/remote-4.png')
    b2.close(); b.close()
pr.terminate(); pr.wait(60); print('errs',errs); 

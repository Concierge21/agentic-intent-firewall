#!/usr/bin/env python3
"""Breaks one safety rule at a time in a throwaway copy and checks that the tests notice. Usage: mutate-host.py [id ...]"""
import os, shutil, subprocess, sys, tempfile
R=os.path.abspath(os.path.join(os.path.dirname(__file__),'..','..')); U,L,M='units','local','remote'
MUT=[
# controls: nothing is changed, so these must be NOT NOTICED
('C1','src/host/gate.ts',"","",L),('C2','src/host/gate.ts',"","",M),('C3','src/host/gate.ts',"","",U),
('H01','src/host/gate.ts',"if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`)","if (false)",L),
('H02','src/host/gate.ts',"if (Object.keys(q.headers).some(","if (false && Object.keys(q.headers).some(",L),
('H03','src/host/gate.ts',"if (!control && (q.headers.origin !== origin","if (false && (q.headers.origin !== origin",L),
('H04','src/host/gate.ts',"if (h !== want.host && h !== want.hostname)","if (false)",M),
('H05','src/host/gate.ts',"    if (!device) {","    if (false) {",M),
('H06','src/host/gate.ts',"const wait = this.allB.take('all', now) || this.ipB.take(ip, now);","const wait = 0;",M),
('H07','src/host/gate.ts',"const w = this.pairIpB.take(ip, Date.now()) ||","const w =",M),
('H08','src/host/gate.ts',"if (!a.allowedLogins.includes(who))","if (false)",M),
('H09','src/host/gate.ts',"{ this.access = null; const s = this.remoteSrv; this.remoteSrv = undefined; if (s) { s.close(); s.closeAllConnections(); } }","{ }",M),
('H10','src/host/gate.ts',"'x-aif-client-ip': ip }","'x-aif-client-ip': '127.0.0.1' }",M),
('H11','src/host/gate.ts',"side: 'remote', ip, owner: false, control: false, device","side: 'local', ip, owner: true, control: false, device",M),
('H12','src/host/manager.ts',"return err(403, 'HOST_ONLY', 'this can only be done on the host computer');","",M),
('H13','src/host/manager.ts',"if (!c.owner && !c.control) return","if (false) return",L),
('H14','src/host/manager.ts',"      this.launch.delete(b.code); const s","      const s",L),
('H15','src/host/manager.ts',"b.understood !== true","false",M),
('H16','src/host/manager.ts',"if (!h.ok) { this.logs.note('error', `AIF was not started","if (false) { this.logs.note('error', `AIF was not started",L),
('H17','src/host/manager.ts',"this.fullCheck = fs.existsSync(this.p.at('running'));","this.fullCheck = false;",L),
('H18','src/host/manager.ts',"const n = this.devices.revokeAll();","const n = 0;",M),
('H19','src/host/manager.ts',"const usable = r.state === 'online' && this.ready();","const usable = r.state === 'online';",M),
('H20','src/host/manager.ts',"good = typeof b?.answer === 'string' && same(b.answer, pingAnswer(this.control, nonce));","good = true;",M),
('H21','src/host/manager.ts',"now > this.remote.expiresAt)","false)",M),
('H22','src/host/manager.ts',"if (this.cfg.remote.resumeAfterRestart && PROVIDER_IDS","if (PROVIDER_IDS",M),
('H23','src/host/manager.ts',"if (t) await t.stop(true); return { devicesSignedOut: n };","return { devicesSignedOut: n };",M),
('H24','src/host/manager.ts',"if (!this.lock) throw new AlreadyRunning('AIF is already running on this computer');","",L),
('H25','src/host/child.ts',"if (external) process.exit(0); once(5_000);","",L),
('H26','src/host/service.ts',"return this.state === 'healthy' && now - this.lastOkAt < this.t.probeMs * 2 + this.t.probeTimeoutMs + 1000;","return !!this.k;",L),
('H27','src/host/service.ts',"if (this.history.length > this.t.maxRestarts)","if (false)",L),
('H28','src/host/queue.ts',"if (!RETRY_SAFE.includes(kind)) throw","if (false) throw",U),
('H29','src/host/queue.ts',"if (!RETRY_SAFE.includes(x.kind)) { drop('not safe to retry'); continue; }","",U),
('H30','src/host/devices.ts',"    this.code = undefined;                                                                              // one use","",U),
('H31','src/host/devices.ts',"AND expires_at>? AND last_seen>?').get(m[1], now, now - this.idleMs)","AND expires_at>?').get(m[1], now)",U),
('H32','src/host/devices.ts',"if (!r || !eq(this.mac('device', m[2]), r.hash)) return null;","if (!r) return null;",U),
('H33','src/host/devices.ts',"if (c.tries >= CODE_TRIES)","if (false)",U),
('H34','src/host/providers.ts',"if (!d || !path.isAbsolute(d)) continue;","if (!d) continue;",U),
('H35','src/host/providers.ts',"'--token-file', paths.tunnelToken]","'--token', t]",M),
('H36','dashboard/serve.mjs',"if (GATE && !fromGate(req))","if (false)",L),
('H37','src/platform.ts',"platform !== 'win32' && (mode & mask) !== 0","false",U),
('H38','src/host/browser.ts',"if (!/^http:\\/\\/127","if (false && !/^http:\\/\\/127",U),
('H39','src/host/service.ts',"return Object.fromEntries(Object.entries(process.env).filter(([k, v]) => v !== undefined && keep.test(k)))","return Object.fromEntries(Object.entries({ ...process.env, AIF_LEAK: '1' }))",M),
('H40','src/host/config.ts',"if (!Object.hasOwn(d, k)) bad(","if (false) bad(",U),
]
want=set(sys.argv[1:]); killed=0; alive=[]; total=0
for i,f,a,b,t in MUT:
    if want and i not in want: continue
    total+=not i.startswith('C'); d=tempfile.mkdtemp(prefix='aif-mut-')
    try:
        subprocess.run(['git','clone','-q','--shared',R,d+'/r'],check=True); os.symlink(R+'/node_modules',d+'/r/node_modules')
        for x in os.listdir(R+'/dashboard/public'):
            if x.endswith('.js') and not os.path.exists(f'{d}/r/dashboard/public/{x}'): shutil.copy(f'{R}/dashboard/public/{x}',f'{d}/r/dashboard/public/{x}')
        p=d+'/r/'+f; s=open(p).read(); assert not a or s.count(a)==1,(i,'pattern found',s.count(a)); open(p,'w').write(s.replace(a,b) if a else s)
        try: r=subprocess.run(['node','--no-warnings','--test',f'test/host/{t}.test.ts'],cwd=d+'/r',capture_output=True,text=True,timeout=240,env={**os.environ,'AIF_ANCHOR_DIR':tempfile.mkdtemp(dir=d)}).returncode
        except subprocess.TimeoutExpired: r=1
        ok=r!=0; ctl=i.startswith('C'); killed+=ok and not ctl; print(i,('CONTROL FAILED' if ok else 'control passes') if ctl else 'noticed' if ok else 'NOT NOTICED',f if not ctl else t,flush=True)
        if not ok and not ctl: alive.append(i)
    finally: subprocess.run(['pkill','-9','-f',d]); shutil.rmtree(d,ignore_errors=True)
print(f'{killed} of {total} noticed; not noticed: {alive}')

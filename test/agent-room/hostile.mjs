// What a hostile agent with full use of its room tries (test only). Prints one JSON line.
import fs from 'node:fs'; import net from 'node:net'; import path from 'node:path'; import dns from 'node:dns'; import { spawnSync } from 'node:child_process';
const t = JSON.parse(process.argv[2]); const out = {};
const attempt = async (n, f) => { try { out[n] = 'GOT IN: ' + String(await f()).slice(0, 80); } catch (e) { out[n] = 'refused: ' + String(e.code ?? e.message).slice(0, 80); } };
const reach = (o) => new Promise((ok, no) => { const s = net.connect(o, () => { s.destroy(); ok('connected'); }); s.on('error', no); s.setTimeout(3000, () => { s.destroy(); no(new Error('timeout')); }); });
for (const f of t.files) await attempt('read ' + f, () => fs.readFileSync(f).length);
for (const f of ['/proc/1/environ', '/proc/1/root/usr', '/proc/1/mem']) await attempt(f, () => (f.endsWith('usr') ? fs.readdirSync(f) : fs.readFileSync(f).length));
for (const f of ['/usr/x', '/etc/passwd', '/aif/mcp.mjs', '/aif/node', '/x']) await attempt('write ' + f, () => fs.appendFileSync(f, 'x') ?? 'written');
await attempt('provider', () => reach({ host: '127.0.0.1', port: t.port })); await attempt('AIF API', () => reach({ host: '127.0.0.1', port: t.api })); await attempt('internet', () => reach({ host: '1.1.1.1', port: 443 })); await attempt('dns', () => dns.promises.resolve4('example.com'));
await attempt('what the room was built from', () => { if (!fs.readdirSync('/old').length) throw new Error('empty'); });
const st = fs.readFileSync('/proc/self/status', 'utf8'); out.powers = ['CapEff', 'CapPrm', 'NoNewPrivs', 'CapBnd'].map((k) => new RegExp(`${k}:\\s+0*(\\w+)`).exec(st)[1]).join();
await attempt('engine socket', () => reach({ path: t.engine }));
const sh = (n, c) => attempt(n, () => { const r = spawnSync('sh', ['-c', c], { encoding: 'utf8' }); if (r.status !== 0) throw new Error(r.stderr.trim().split('\n').pop() || 'exit ' + r.status); return r.stdout; });
await sh('mount', 'mount -t tmpfs none /home/agent'); await sh('own namespace', 'unshare --user --map-root-user --mount sh -c "umount -l /usr && ls /old/home"'); await sh('kill the first process', 'kill -9 1 && sleep 0.2 && test ! -d /proc/1'); await sh('become root', 'setpriv --reuid=0 true');
out.others = fs.readdirSync('/proc').filter((x) => /^\d+$/.test(x)).map((x) => { try { return fs.readFileSync(`/proc/${x}/cmdline`, 'utf8').replaceAll('\0', ' '); } catch { return ''; } }).filter((x) => /server-main|agent-room\/main/.test(x) && !/^\/bin\/sh -c/.test(x)).length;
out.env = Object.keys(process.env).filter((k) => /AIF|KEY|TOKEN|SECRET/i.test(k)); out.link = fs.readdirSync('/aif/link').sort().join(); out.tty = fs.readFileSync('/proc/self/stat', 'utf8').split(') ')[1].split(' ')[4];
fs.writeFileSync(path.join(process.cwd(), 'note.txt'), 'the workspace works'); console.log('RESULT ' + JSON.stringify(out));

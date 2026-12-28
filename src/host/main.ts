#!/usr/bin/env node
/**
 * AIF on your own computer.
 *   node src/host/main.ts [start]      start AIF and open it in the browser (or open the copy that is already running)
 *   node src/host/main.ts status       what is running, as text            (exit code 0 online, 3 not online, 4 not running)
 *   node src/host/main.ts remote-off   switch remote access off now
 *   node src/host/main.ts stop         shut AIF down
 *   node src/host/main.ts logs         the recovery log
 *   node src/host/main.ts backup <new file>      copy the database safely (also while AIF is running)
 *   node src/host/main.ts restore <backup file>  put a backup in place (AIF must be stopped; every agent starts blocked, see docs/host/RECOVERY.md)
 *   node src/host/main.ts reset-second-factor    the phone and the recovery codes are lost: that administrator signs in with the password alone
 *   node src/host/main.ts reset-password         new password for the administrator created at setup (asks for it)
 * Options: --home <folder> (default ~/.aif-host), --no-open (do not open a browser)
 */
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { acquireLock } from './lock.ts';
import { baseEnv } from './service.ts';
import { pathsFor } from './config.ts';
import { AlreadyRunning, HostManager } from './manager.ts';
import { openBrowser } from './browser.ts';
import { closeProcess, withPermit } from '../netguard.ts';

const argv = process.argv.slice(2); const hi = argv.indexOf('--home'); const home = hi >= 0 ? argv.splice(hi, 2)[1] : undefined;
const no = argv.indexOf('--no-open'); const noOpen = no >= 0; if (noOpen) argv.splice(no, 1);
const cmd = argv[0] ?? 'start'; const p = pathsFor(home); const say = (s: string) => process.stdout.write(s + '\n');
const show = (url: string) => { if (noOpen) say(`Open this address once, within 2 minutes: ${url}`); else openBrowser(url, () => say(`The browser could not be opened. Open this address yourself, within 2 minutes:\n  ${url}`)); };
/** Started by double-click: keep the window open so the message can be read. */
const quit = (code: number) => { if (process.env.AIF_LAUNCHER && process.stdin.isTTY) { say('\n  Press Enter to close this window.'); process.stdin.once('data', () => process.exit(code)); } else process.exit(code); };
async function call(method: string, path: string): Promise<any> {
  let c: any; try { c = JSON.parse(fs.readFileSync(p.at('control.json'), 'utf8')); } catch { return null; }
  try { const r = await withPermit('127.0.0.1', Number(c.port), () => fetch(`http://127.0.0.1:${c.port}/host/api${path}`, { method, headers: { 'x-aif-control': c.secret, ...(method === 'POST' ? { 'content-type': 'application/json' } : {}) }, body: method === 'POST' ? '{}' : undefined, signal: AbortSignal.timeout(20_000) })); return await r.json(); } catch { return null; }
}
/** The existing operator tool (src/cli.ts) with this home folder's paths filled in. */
const operator = (args: string[], input?: string) => spawnSync(process.execPath, ['--no-warnings', fileURLToPath(new URL('../cli.ts', import.meta.url)), ...args], { encoding: 'utf8', input, windowsHide: true, env: { ...baseEnv(), AIF_DB_PATH: p.db, AIF_ANCHOR_DIR: p.anchors, AIF_SIGNING_KEY_FILE: p.signingKey, AIF_KEYRING_DIR: p.keyring, ...(fs.existsSync(p.backupKey) ? { AIF_BACKUP_KEY_FILE: p.backupKey } : {}) } });
async function askHidden(q: string): Promise<string> {
  const i = process.stdin; if (!i.isTTY) { let t = ''; for await (const d of i) t += d; return t.replace(/\r?\n$/, ''); }
  process.stdout.write(q); i.setRawMode(true); i.resume(); let t = '';
  return new Promise((ok) => i.on('data', function f(d: Buffer) { for (const c of d.toString('utf8')) { if (c === '\r' || c === '\n') { i.off('data', f); i.setRawMode(false); i.pause(); say(''); ok(t); return; } if (c === '\u0003') process.exit(130); t = c === '\u007f' || c === '\b' ? t.slice(0, -1) : t + c; } }));
}
if (cmd === 'start') {
  say('\n  AIF · Agentic Intent Firewall\n  Keep this window open while you use AIF. Press Ctrl+C to shut it down.\n');
  const h = new HostManager({ paths: p, openBrowser: show, onExit: (c) => process.exit(c) });
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(s, () => void h.shutdown(s === 'SIGHUP' ? 'the window was closed' : 'you asked it to stop'));
  for (const s of ['uncaughtException', 'unhandledRejection'] as const) process.on(s, (e: any) => { try { h.logs.note('error', `Host Manager problem: ${String(e?.message ?? e).slice(0, 200)}. Shutting down safely`); } catch { say(String(e)); } void h.shutdown('internal problem', 1); setTimeout(() => process.exit(1), 45_000).unref(); });
  // From here on this program opens only connections it knows (R02): a new one, wherever it is written, is refused and recorded.
  closeProcess('host-manager', (target) => { h.logs.security('connection-refused', { target }); h.logs.note('error', 'AIF tried to open a connection it does not know. It was refused'); });
  try { await h.start(); }
  catch (e) {
    if (e instanceof AlreadyRunning) { const r = await call('GET', '/launch'); if (r?.ok) { say('  AIF is already running. Opening it in your browser.'); show(r.data.url); setTimeout(() => process.exit(0), 1500); } else { say('  AIF is already running or still shutting down, but it does not answer. Wait a minute and try again.'); quit(1); } }
    else { say(`  AIF could not start: ${(e as Error).message}`); quit(1); }
  }
} else if (cmd === 'status') {
  const r = await call('GET', '/status'); if (!r?.ok) { say('AIF is not running on this computer.'); process.exit(4); }
  const d = r.data; say(d.headline); say(`  address on this computer: ${d.localUrl}`); for (const s of d.services) say(`  ${s.label}: ${s.state} (${s.detail})`); say(`  database: ${d.database.state} (${d.database.detail})`); say(`  agents: ${d.agents}`); say(`  internet: ${d.internet.state}`); say(`  remote access: ${d.remote.state}${d.remote.url ? ` at ${d.remote.url} (${d.remote.permanence} address)` : ''}: ${d.remote.detail}`); process.exit(d.overall === 'online' ? 0 : 3);
} else if (cmd === 'remote-off') { const r = await call('POST', '/remote/off'); say(r?.ok ? 'Remote access is off.' : 'AIF is not running, so remote access is off.'); process.exit(0); }
else if (cmd === 'stop') { const r = await call('POST', '/shutdown'); say(r?.ok ? 'AIF is shutting down.' : 'AIF is not running.'); process.exit(0); }
else if (cmd === 'logs') { try { say(fs.readFileSync(p.at('recovery.log'), 'utf8').trimEnd()); } catch { say('No log yet.'); } process.exit(0); }
else if (cmd === 'backup' && argv[1]) { const r = operator(['backup', '--to', path.resolve(argv[1])]); say(r.status === 0 ? `Backup saved: ${path.resolve(argv[1])}\nIt holds your AIF data but not the keys${fs.existsSync(p.backupKey) ? ', and it is encrypted' : ''}. Keep a separate, private copy of the "keys" folder: without it a backup cannot be used.` : r.stderr.trim()); process.exit(r.status ?? 1); }
else if (cmd === 'restore' && argv[1]) {
  const l = acquireLock(p.at('host.lock')); if (!l) { say('Stop AIF first.'); process.exit(1); }
  const r = operator(['restore', '--from', path.resolve(argv[1])]); l.release(); say(r.status === 0 ? 'The backup is in place. For safety every organization starts blocked, open approvals are cancelled, everybody must sign in again and agents need new keys. Read docs/host/RECOVERY.md before you unblock.' : r.stderr.trim()); process.exit(r.status ?? 1);
} else if (cmd === 'reset-password') {
  let who: any; try { who = JSON.parse(fs.readFileSync(p.at('setup-complete'), 'utf8')); } catch { say('AIF has not been set up yet.'); process.exit(1); }
  const a = await askHidden(`New password for ${who.userId}: `); if (process.stdin.isTTY && a !== await askHidden('Again: ')) { say('The two passwords are not the same.'); process.exit(1); }
  const r = operator(['set-password', '--org', who.orgId, '--user', who.userId], a + '\n'); say(r.status === 0 ? 'The password is changed and every earlier sign-in has ended.' : r.stderr.trim()); process.exit(r.status ?? 1);
} else if (cmd === 'reset-second-factor') {
  let who: any; try { who = JSON.parse(fs.readFileSync(p.at('setup-complete'), 'utf8')); } catch { say('AIF has not been set up yet.'); process.exit(1); }
  const r = operator(['reset-second-factor', '--org', who.orgId, '--user', who.userId]); say(r.status === 0 ? `The second factor of ${who.userId} is off and every earlier sign-in has ended. Set up a new one after signing in.` : r.stderr.trim()); process.exit(r.status ?? 1);
} else { say('Use: start | status | remote-off | stop | logs | backup <file> | restore <file> | reset-password | reset-second-factor   [--home <folder>] [--no-open]'); process.exit(2); }

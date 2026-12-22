#!/usr/bin/env node
/**
 * AIF on your own computer.
 *   node src/host/main.ts [start]      start AIF and open it in the browser (or open the copy that is already running)
 *   node src/host/main.ts status       what is running, as text            (exit code 0 online, 3 not online, 4 not running)
 *   node src/host/main.ts remote-off   switch remote access off now
 *   node src/host/main.ts stop         shut AIF down
 *   node src/host/main.ts logs         the recovery log
 * Options: --home <folder> (default ~/.aif-host), --no-open (do not open a browser)
 */
import fs from 'node:fs';
import { pathsFor } from './config.ts';
import { AlreadyRunning, HostManager } from './manager.ts';
import { openBrowser } from './browser.ts';

const argv = process.argv.slice(2); const hi = argv.indexOf('--home'); const home = hi >= 0 ? argv.splice(hi, 2)[1] : undefined;
const no = argv.indexOf('--no-open'); const noOpen = no >= 0; if (noOpen) argv.splice(no, 1);
const cmd = argv[0] ?? 'start'; const p = pathsFor(home); const say = (s: string) => process.stdout.write(s + '\n');
const show = (url: string) => { if (noOpen) say(`Open this address once, within 2 minutes: ${url}`); else openBrowser(url, () => say(`The browser could not be opened. Open this address yourself, within 2 minutes:\n  ${url}`)); };
/** Started by double-click: keep the window open so the message can be read. */
const quit = (code: number) => { if (process.env.AIF_LAUNCHER && process.stdin.isTTY) { say('\n  Press Enter to close this window.'); process.stdin.once('data', () => process.exit(code)); } else process.exit(code); };
async function call(method: string, path: string): Promise<any> {
  let c: any; try { c = JSON.parse(fs.readFileSync(p.at('control.json'), 'utf8')); } catch { return null; }
  try { const r = await fetch(`http://127.0.0.1:${c.port}/host/api${path}`, { method, headers: { 'x-aif-control': c.secret, ...(method === 'POST' ? { 'content-type': 'application/json' } : {}) }, body: method === 'POST' ? '{}' : undefined, signal: AbortSignal.timeout(20_000) }); return await r.json(); } catch { return null; }
}
if (cmd === 'start') {
  say('\n  AIF · Agentic Intent Firewall\n  Keep this window open while you use AIF. Press Ctrl+C to shut it down.\n');
  const h = new HostManager({ paths: p, openBrowser: show, onExit: (c) => process.exit(c) });
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(s, () => void h.shutdown(s === 'SIGHUP' ? 'the window was closed' : 'you asked it to stop'));
  for (const s of ['uncaughtException', 'unhandledRejection'] as const) process.on(s, (e: any) => { try { h.logs.note('error', `Host Manager problem: ${String(e?.message ?? e).slice(0, 200)}. Shutting down safely`); } catch { say(String(e)); } void h.shutdown('internal problem', 1); setTimeout(() => process.exit(1), 45_000).unref(); });
  try { await h.start(); }
  catch (e) {
    if (e instanceof AlreadyRunning) { const r = await call('GET', '/launch'); if (r?.ok) { say('  AIF is already running. Opening it in your browser.'); show(r.data.url); setTimeout(() => process.exit(0), 1500); } else { say('  AIF is already running or still shutting down, but it does not answer. Wait a minute and try again.'); quit(1); } }
    else { say(`  AIF could not start: ${(e as Error).message}`); quit(1); }
  }
} else if (cmd === 'status') {
  const r = await call('GET', '/status'); if (!r?.ok) { say('AIF is not running on this computer.'); process.exit(4); }
  const d = r.data; say(d.headline); say(`  address on this computer: ${d.localUrl}`); for (const s of d.services) say(`  ${s.label}: ${s.state} (${s.detail})`); say(`  database: ${d.database.state} (${d.database.detail})`); say(`  internet: ${d.internet.state}`); say(`  remote access: ${d.remote.state}${d.remote.url ? ` at ${d.remote.url} (${d.remote.permanence} address)` : ''}: ${d.remote.detail}`); process.exit(d.overall === 'online' ? 0 : 3);
} else if (cmd === 'remote-off') { const r = await call('POST', '/remote/off'); say(r?.ok ? 'Remote access is off.' : 'AIF is not running, so remote access is off.'); process.exit(0); }
else if (cmd === 'stop') { const r = await call('POST', '/shutdown'); say(r?.ok ? 'AIF is shutting down.' : 'AIF is not running.'); process.exit(0); }
else if (cmd === 'logs') { try { say(fs.readFileSync(p.at('recovery.log'), 'utf8').trimEnd()); } catch { say('No log yet.'); } process.exit(0); }
else { say('Use: start | status | remote-off | stop | logs   [--home <folder>] [--no-open]'); process.exit(2); }

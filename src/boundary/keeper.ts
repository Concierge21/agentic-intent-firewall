/**
 * The keeper: the only part of AIF that runs as root. It prepares the folders, starts the engine inside the boundary, attacks that boundary from outside, and
 * examines agent rooms for the engine, which has no right to look at them itself. It holds no password, opens no port, and reads nothing an agent wrote.
 * The engine can ask it for exactly two things: look at a room, and end a room it has looked at. There is no request that starts a program.
 */
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { Keyring } from '../keyring.ts';
import { RoomNotVerified, verifyRoom } from '../agent-room/verify.ts';
import { BoundaryError, engineEnv, layout, onlyRootChanges, onlyRootChangesTree, processesOf } from './config.ts';
import type { BoundaryConfig, Layout } from './config.ts';
import { unreadableNode, vault } from './vault.ts';
import { protectDestinations } from './net.ts';

export const CODE = path.resolve(import.meta.dirname, '../..');
const bad = (m: string): never => { throw new BoundaryError(m); };
export function assertRoot(): void { if (process.platform !== 'linux') bad('the boundary exists for Linux only. On this system AIF accepts no agents (docs/platform/PLATFORMS.md)'); if (process.getuid!() !== 0) bad('the keeper must be started by root: only root can give AIF an account that nothing else can use'); }
/** Folders and first keys. Never overwrites anything. */
export function prepare(c: BoundaryConfig): Layout {
  const l = layout(c.home); assertRoot(); const parent = path.dirname(c.home); if (!fs.existsSync(parent)) bad(`${parent} does not exist`); onlyRootChanges(parent, 'the folder above home');
  const dir = (p: string, uid: number, gid: number, mode: number) => { let made = false; try { fs.mkdirSync(p, { mode }); made = true; } catch (e: any) { if (e.code !== 'EEXIST') throw e; } const st = fs.lstatSync(p); if (made) { fs.chownSync(p, uid, gid); fs.chmodSync(p, mode); } else if (!st.isDirectory() || st.uid !== uid || (st.mode & 0o777) !== mode) bad(`${p} must be a folder of account ${uid} with mode ${mode.toString(8)}`); return made; };
  dir(l.home, 0, 0, 0o700); dir(l.bin, 0, 0, 0o755); dir(l.rooms, 0, 0, 0o700); const { uid, gid } = c.engine;
  dir(l.state, uid, gid, 0o700); for (const p of [path.dirname(l.db), l.anchors, l.keys, l.connectors, l.run, l.backups]) dir(p, uid, gid, 0o700);
  if (!fs.existsSync(l.signingKey)) { if (fs.existsSync(l.db)) bad(`${l.db} exists, but its signing key does not`); fs.writeFileSync(l.signingKey, randomBytes(48).toString('base64url'), { mode: 0o600, flag: 'wx' }); fs.chownSync(l.signingKey, uid, gid); }
  if (!fs.existsSync(l.keyring)) { Keyring.init(l.keyring); for (const f of [l.keyring, ...fs.readdirSync(l.keyring).map((x) => path.join(l.keyring, x))]) fs.chownSync(f, uid, gid); } return l;
}
/** Every file of AIF belongs to its account and is closed to all others. */
export function checkState(c: BoundaryConfig, l: Layout): string[] {
  const files: string[] = [], todo = [l.state]; while (todo.length) { const d = todo.pop()!; for (const e of fs.readdirSync(d, { withFileTypes: true })) { const f = path.join(d, e.name), st = fs.lstatSync(f); if (st.isSymbolicLink()) bad(`${f} is a link; AIF's files must be here themselves`); if (st.uid !== c.engine.uid) bad(`${f} does not belong to AIF's account (chown ${c.engine.uid}:${c.engine.gid})`); if ((st.mode & 0o077) !== 0 && !st.isSocket()) bad(`${f} is open to other accounts (chmod go= it)`); if (st.isFile() && st.nlink > 1) bad(`${f} has a second name somewhere else`); if (st.isDirectory()) todo.push(f); else if (st.isFile()) files.push(f); } }
  return files;
}
/** AIF's program: what runs, what it uses, and where that really is. */
export function program(): string[] { const more: string[] = []; if ((fs.statSync(CODE).mode & 0o005) !== 0o005) bad(`${CODE} cannot be read by AIF's account. AIF's program is no secret: chmod go+rx ${CODE}`); for (const x of ['src', 'node_modules', 'package.json']) { const p = path.join(CODE, x); onlyRootChangesTree(p, "AIF's program"); const r = fs.realpathSync(p); if (r !== p) more.push(r); } return more; }
const run = (c: BoundaryConfig, l: Layout, command: string[]) => { const mnt = path.join(l.home, 'view'); fs.mkdirSync(mnt, { recursive: true, mode: 0o700 }); return vault({ id: c.engine, node: unreadableNode(l.bin), code: CODE, readOnly: program(), writable: [l.state], mountpoint: mnt, command }); };
/** One of AIF's own command line programs, inside the boundary: administrator accounts, tickets, backups. */
export function runInside(c: BoundaryConfig, script: string, args: string[], stdio: 'inherit' | 'pipe' = 'inherit', input?: string) {
  const l = prepare(c); const v = run(c, l, [path.join(CODE, script), ...args]);
  return spawnSync(v.command, v.args, { stdio: input === undefined ? stdio : ['pipe', stdio, stdio], input, env: engineEnv(c, l), cwd: '/', encoding: 'utf8' });
}
const PROBE = fs.readFileSync(path.join(import.meta.dirname, 'probe.mjs'), 'utf8');      // handed over as text: the attacking account need not be able to read AIF's folder
export interface Attack { as: string; uid: number; tried: number; got: string[] }
/** Attacks from outside: under the engine's OWN account, under the filter's account, and under one that has nothing to do with AIF. */
export async function attack(c: BoundaryConfig, l: Layout, pids: number[], files: string[]): Promise<Attack[]> {
  const one = (as: string, uid: number, gid: number) => new Promise<Attack>((ok) => {
    const own = uid === c.engine.uid; const arg = JSON.stringify({ pids, files, sockets: [l.socket], addresses: own ? [] : c.protectedDestinations });
    const k = spawn('/usr/bin/setpriv', [`--reuid=${uid}`, `--regid=${gid}`, '--clear-groups', process.execPath, '--no-warnings', '--input-type=module', '-e', PROBE, arg], { cwd: '/', env: { PATH: '/usr/bin:/bin' }, stdio: ['ignore', 'pipe', 'ignore'], timeout: 30_000 }); let out = '';
    k.stdout.on('data', (d) => (out += d)); k.on('error', () => ok({ as, uid, tried: 0, got: ['the attack could not be run'] })); k.on('close', () => { try { const r = JSON.parse(out); ok({ as, uid, tried: r.tried, got: r.uid === uid ? r.got : ['the attack ran under another account'] }); } catch { ok({ as, uid, tried: 0, got: ['the attack gave no result'] }); } }); });
  return Promise.all([one("AIF's own account", c.engine.uid, c.engine.gid), one("the filter's account", c.gate.uid, c.gate.gid), one('another account', 65_534, 65_534)]);
}
export interface Kept { child: ChildProcess; layout: Layout; attacks: Attack[]; exit: Promise<number>; stop: () => void }
/** Starts the engine and keeps it. Resolves when the engine is sealed, that is, after every attack from outside has failed. */
export async function keep(c: BoundaryConfig, o: { script?: string; args?: string[]; stdio?: 'inherit' | 'pipe'; say?: (o: object) => void; env?: Record<string, string>; onMessage?: (m: any, child: ChildProcess) => void } = {}): Promise<Kept> {
  assertRoot(); const say = o.say ?? (() => {}); onlyRootChanges(fs.realpathSync(process.execPath), 'Node'); const l = prepare(c), files = checkState(c, l);
  for (const end = Date.now() + 5000; Date.now() < end && [c.engine, c.gate].some((i) => processesOf(i.uid).length);) await new Promise((r) => setTimeout(r, 100));      // rooms of an engine that has just ended are ending too
  for (const id of [c.engine, c.gate]) { const p = processesOf(id.uid); if (p.length) bad(`programs already run under the account '${id.name}': ${p.slice(0, 5).map((x) => `${x.name} (${x.pid})`).join(', ')}. It must belong to AIF alone; is AIF running already?`); }
  protectDestinations(c.engine.uid, c.protectedDestinations); fs.rmSync(l.socket, { force: true });
  const v = run(c, l, [path.join(CODE, o.script ?? 'src/server-main.ts'), ...(o.args ?? [])]); const child = spawn(v.command, v.args, { cwd: '/', env: { ...engineEnv(c, l), ...o.env, AIF_BOUNDARY: '1' }, stdio: ['ignore', o.stdio ?? 'inherit', o.stdio ?? 'inherit', 'ipc'] });
  const rooms = new Map<number, { started: string; first: number }>(); let result: Attack[] = [];
  const exit = new Promise<number>((ok) => { child.on('error', () => ok(127)); child.on('exit', (code) => ok(code ?? 137)); });
  const sealed = new Promise<void>((ok, no) => {
    void exit.then((x) => no(new BoundaryError(`the engine did not start (${x})`)));
    child.on('message', (m: any) => { void (async () => {
      if (m?.t === 'hello' && !result.length) {
        result = await attack(c, l, [child.pid!], files); const holes = result.flatMap((a) => a.got.map((g) => `${a.as}: ${g}`)); say({ boundary: { attacks: result.reduce((n, a) => n + a.tried, 0), holes } });
        child.send({ t: 'sealed', problems: holes.slice(0, 20), attacks: result.reduce((n, a) => n + a.tried, 0) }); if (holes.length) { no(new BoundaryError(`the boundary has holes: ${holes.slice(0, 5).join('; ')}`)); setTimeout(() => child.kill('SIGKILL'), 2000).unref(); } else ok();
      } else if (m?.t === 'verify' && Number.isSafeInteger(m.n)) {
        let answer: object; try { answer = { room: look(c, l, m, rooms) }; } catch (e) { answer = { error: e instanceof RoomNotVerified ? e.message : 'it could not be examined' }; } child.send({ t: 'room', n: m.n, ...answer });
      } else if (m?.t === 'end') { const r = rooms.get(m.pid); if (r && r.started === m.started) { rooms.delete(m.pid); try { if (parentOf(m.pid) === r.first) process.kill(r.first, 'SIGKILL'); } catch { /* it has ended */ } } }
      else o.onMessage?.(m, child);
    })().catch(() => child.kill('SIGKILL')); });
  });
  await sealed;
  // Nobody but AIF uses these two accounts, and AIF's programs are always inside a view of their own. Anything else is a break-in or a wrong setup: AIF stops.
  const outside = fs.readlinkSync('/proc/self/ns/mnt'); const watch = setInterval(() => { for (const p of [c.engine, c.gate].flatMap((i) => processesOf(i.uid))) { let at = ''; try { at = fs.readlinkSync(`/proc/${p.pid}/ns/mnt`); } catch { continue; } if (at === outside) { say({ alarm: `a foreign program runs under AIF's account: ${p.name} (${p.pid}). AIF stops` }); child.kill('SIGKILL'); clearInterval(watch); return; } } }, 1000); watch.unref(); void exit.then(() => clearInterval(watch));
  return { child, layout: l, attacks: result, exit, stop: () => child.kill('SIGTERM') };
}
const parentOf = (pid: number): number => { const s = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'); return Number(s.slice(s.lastIndexOf(')') + 2).split(' ')[1]); };
/** What a room must not see: AIF's own places always, whatever the engine names in addition. */
export const unseen = (l: Layout, more: unknown): string[] => [...new Set([l.home, l.state, l.socket, ...(Array.isArray(more) ? more.filter((x): x is string => typeof x === 'string' && path.isAbsolute(x)) : [])])];
/** The engine says which process and which workspace; everything else, above all what the room must not see, the keeper knows itself. */
function look(c: BoundaryConfig, l: Layout, m: any, rooms: Map<number, { started: string; first: number }>) {
  if (typeof m.workspace !== 'string' || !path.isAbsolute(m.workspace)) throw new RoomNotVerified('no workspace');
  const r = verifyRoom(m.pid, m.workspace, unseen(l, m.secret), [c.engine, c.gate]); const first = parentOf(r.pid);
  // the first process of the room: ending it ends everything inside. It must be the start of a separate world of processes, never something of this computer
  if (first < 2 || fs.readlinkSync(`/proc/${first}/ns/pid`) === fs.readlinkSync('/proc/self/ns/pid')) throw new RoomNotVerified('its first process could not be found'); rooms.set(r.pid, { started: r.started, first }); return r;
}

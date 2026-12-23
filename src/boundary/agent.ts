/** Starts one agent for an engine inside the boundary. Runs as root, and ends with the agent. Three accounts take part: AIF's, the gate's and the agent's. */
import { spawn } from 'node:child_process';
import type { StdioOptions } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { loadAgentRoom } from '../agent-room/config.ts';
import { collect, waitForFirst } from '../agent-room/launch.ts';
import type { RunningAgent } from '../agent-room/launch.ts';
import { agentRoom } from '../agent-room/room.ts';
import { EngineClient } from '../owner/client.ts';
import { BoundaryError, layout, onlyRootChanges } from './config.ts';
import type { BoundaryConfig } from './config.ts';
import { CODE, assertRoot, program } from './keeper.ts';
import { unreadableNode, vault } from './vault.ts';

const connected = (p: string) => new Promise<net.Socket>((ok, no) => { const s = net.connect(p); s.once('error', () => no(new BoundaryError(`AIF does not answer at ${p}. Start it first`))); s.once('connect', () => { s.pause(); ok(s); }); });
export async function runAgent(c: BoundaryConfig, file: string, o: { command?: string[]; secret?: string[]; stdio?: StdioOptions; env?: NodeJS.ProcessEnv; say?: (s: string) => void } = {}): Promise<RunningAgent> {
  assertRoot(); onlyRootChanges(file, 'the agent file'); const l = layout(c.home), a = loadAgentRoom(file), more = program(); if (o.command?.length) a.command = o.command;
  if (a.engineSocket !== l.socket) throw new BoundaryError(`engineSocket must be ${l.socket}`); const say = o.say ?? (() => {});
  const client = new EngineClient(l.socket); const { m, places, env } = await collect(a, client, { secret: [l.home, l.state, file, ...(o.secret ?? [])], stdio: o.stdio, env: o.env }).finally(() => void client.close());
  const account = places.account!; if ([c.engine, c.gate].some((x) => x.uid === account.uid || x.gid === account.gid)) throw new BoundaryError("the workspace belongs to an account of AIF; the agent needs another one");
  const base = fs.mkdtempSync(path.join(l.rooms, 'room-')), link = path.join(base, 'link'), view = path.join(base, 'view'); fs.mkdirSync(view); fs.mkdirSync(link); fs.chownSync(link, c.gate.uid, c.gate.gid); fs.chmodSync(link, 0o755);
  const clean = () => { for (const f of fs.readdirSync(link)) fs.rmSync(path.join(link, f), { force: true }); for (const d of [link, view, base]) try { fs.rmdirSync(d); } catch { /* still in use */ } };
  const socket = await connected(l.socket).catch((e) => { clean(); throw e; }); let why = '', inside = false, kill = () => {};
  const v = vault({ id: c.gate, node: unreadableNode(l.bin), code: CODE, readOnly: more, writable: [link], mountpoint: view, ownProcesses: true, command: [path.join(CODE, 'src/boundary/gate.ts'), link] });
  const gate = spawn(v.command, v.args, { cwd: '/', env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin', HOME: '/tmp', LANG: 'C.UTF-8', NODE_ENV: 'production' }, stdio: ['ignore', 'ignore', 'inherit', 'ipc', socket] }); socket.destroy();       // this copy only; the gate keeps its own
  const gateEnd = new Promise<void>((ok) => { gate.on('error', () => ok()); gate.on('exit', () => ok()); });
  try {
    await new Promise<void>((ok, no) => { void gateEnd.then(() => no(new BoundaryError(why || 'the gate did not start'))); const t = setTimeout(() => no(new BoundaryError('the gate did not answer')), 30_000); t.unref();
      gate.on('message', (x: any) => { if (x?.t === 'hello') gate.send({ t: 'open', m }); else if (x?.t === 'ready') { clearTimeout(t); ok(); } else if (x?.t === 'refused' || x?.t === 'gone') { why ||= String(x.why ?? ''); if (x.t === 'refused') inside = false; no(new BoundaryError(why || 'the connection to AIF was lost')); kill(); } }); });
    const r = agentRoom({ link, workspace: a.workspace, programs: a.programs, hidden: places.secret, account, command: a.command, env });
    const child = spawn(r.command, r.args, { env: r.env, cwd: '/', stdio: o.stdio ?? 'inherit', detached: true }); let ended = false; kill = () => { if (!ended) child.kill('SIGKILL'); }; void gateEnd.then(kill);      // no gate, no room
    if (child.pid) void waitForFirst(child.pid).then((n) => { inside = true; gate.send({ t: 'room', pid: n }); }, () => { why ||= 'the room did not start'; kill(); });
    const exit = new Promise<number>((ok) => { child.on('error', () => ok(127)); child.on('close', (code) => ok(code ?? 137)); }).then(async (x) => { ended = true; r.cleanup(); gate.kill('SIGKILL'); await gateEnd; clean(); if (why) { say(`the agent was not started: ${why}`); return 2; } if (!inside) return 2; return x; });
    return { child, exit, stop: () => kill() };
  } catch (e) { gate.kill('SIGKILL'); await gateEnd; clean(); throw e; }
}

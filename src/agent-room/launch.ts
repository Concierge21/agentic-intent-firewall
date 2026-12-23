/** Agent room: puts the parts together. Key, session and the connection to AIF stay in this process, outside the room. */
import { spawn } from 'node:child_process';
import type { ChildProcess, StdioOptions } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createMcpGateway } from '../mcp/gateway.ts';
import { EngineClient } from '../owner/client.ts';
import { LeasingEngine } from '../owner/protocol.ts';
import { AgentRoomError, checkPlaces, readPrivate } from './config.ts';
import type { AgentRoomConfig } from './config.ts';
import { createFilter } from './filter.ts';
import type { FilterOptions } from './filter.ts';
import { agentRoom } from './room.ts';

export interface RunningAgent { child: ChildProcess; exit: Promise<number>; stop: () => void }
export async function launchAgent(c: AgentRoomConfig, o: { secret?: string[]; stdio?: StdioOptions; say?: (s: string) => void; filter?: Partial<FilterOptions>; env?: NodeJS.ProcessEnv } = {}): Promise<RunningAgent> {
  if (process.platform !== 'linux') throw new AgentRoomError('an agent room needs Linux. On this system run the agent on another computer or in a virtual machine');
  if (!c.command.length) throw new AgentRoomError('no command: name the program of the agent');
  const from = o.env ?? process.env; const say = o.say ?? (() => {}); const apiKey = readPrivate(c.keyFile), sessionId = readPrivate(c.sessionFile);
  const missing = c.passEnv.filter((k) => from[k] === undefined); if (missing.length) throw new AgentRoomError(`passEnv: ${missing.join(', ')} is not set`);
  const client = new EngineClient(c.engineSocket); let link = ''; const servers: net.Server[] = []; const ends: Array<() => void> = [];
  const close = () => { for (const e of ends.splice(0)) e(); for (const s of servers) s.close(); if (link) fs.rmSync(link, { recursive: true, force: true }); void client.close(); };
  try {
    let named: string[]; try { named = (await client.enterRoom()).secret; } catch (e) { throw new AgentRoomError(`AIF does not answer at ${c.engineSocket} (${(e as Error).message}). Start AIF first`); }
    const places = checkPlaces(c, [...named, ...(o.secret ?? [])]);
    link = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-link-')); fs.chmodSync(link, 0o700); const { account } = places;
    const listen = async (s: net.Server, name: string) => { const p = path.join(link, name); await new Promise<void>((ok, no) => { s.once('error', no); s.listen(p, ok); }); servers.push(s); if (account) fs.chownSync(p, account.uid, account.gid); };
    const engine = c.leases ? new LeasingEngine(client) : client;
    await listen(net.createServer((s) => { s.on('error', () => s.destroy()); const g = createMcpGateway(engine, { apiKey, sessionId }); s.on('close', () => { void g.close(); }); void g.connect(new StdioServerTransport(s, s)); ends.push(() => s.destroy()); }), 'mcp.sock');
    const told = new Set<string>(); const refused = (target: string, why: string) => { if (told.has(target) || told.size >= 50) return; told.add(target); say(`refused: ${target} (${why})`); void client.reportRefused(apiKey, target).catch(() => {}); };
    const upstream = c.upstreamProxy === 'env' ? from.HTTPS_PROXY ?? from.https_proxy : c.upstreamProxy; if (c.upstreamProxy === 'env' && !upstream) throw new AgentRoomError("upstreamProxy is 'env', but HTTPS_PROXY is not set");
    if (c.hosts.length) { const f = createFilter({ hosts: c.hosts, upstream, refused, ...o.filter }); f.on('connection', (s) => ends.push(() => s.destroy())); await listen(f, 'net.sock'); }
    if (account) fs.chownSync(link, account.uid, account.gid);
    const proxy: Record<string, string> = c.hosts.length ? { HTTPS_PROXY: 'http://127.0.0.1:3128', https_proxy: 'http://127.0.0.1:3128', HTTP_PROXY: 'http://127.0.0.1:3128', NO_PROXY: 'localhost,127.0.0.1', no_proxy: 'localhost,127.0.0.1' } : {};
    const r = agentRoom({ link, workspace: c.workspace, programs: c.programs, hidden: places.secret, account, command: c.command,
      env: { HOME: '/home/agent', USER: 'agent', LANG: 'C.UTF-8', ...(from.TERM ? { TERM: from.TERM } : {}), ...proxy, ...Object.fromEntries(c.passEnv.map((k) => [k, from[k]!])), ...c.env } });
    // detached = a session of its own: the agent cannot type into the owner's terminal
    const child = spawn(r.command, r.args, { env: r.env, cwd: '/', stdio: o.stdio ?? 'inherit', detached: true });
    const exit = new Promise<number>((ok) => { child.on('error', () => ok(127)); child.on('close', (code) => ok(code ?? 137)); }).then((x) => { r.cleanup(); close(); return x; });
    return { child, exit, stop: () => child.kill('SIGKILL') };
  } catch (e) { close(); throw e; }
}

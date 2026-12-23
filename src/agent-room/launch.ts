/** Agent room: puts the parts together. Ticket, credential and the connection to AIF stay in this process, outside the room. */
import { spawn } from 'node:child_process';
import type { ChildProcess, StdioOptions } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { createMcpGateway } from '../mcp/gateway.ts';
import { EngineClient } from '../owner/client.ts';
import { CredentialHolder, CredentialedEngine } from '../agent-proof.ts';
import { AgentRoomError, checkPlaces, privateFilesIn, readPrivate } from './config.ts';
import type { AgentRoomConfig } from './config.ts';
import { createFilter } from './filter.ts';
import type { FilterOptions } from './filter.ts';
import { agentRoom } from './room.ts';
import { firstInRoom } from './verify.ts';

/** The key values in a key file of AIF: the whole file when it is one value, otherwise every long random-looking value in it. Never from settings files: a path is no secret. */
export function keyValues(p: string, depth = 0): string[] {
  let st: fs.Stats; try { st = fs.statSync(p); } catch { return []; } if (st.isDirectory()) return depth < 3 ? fs.readdirSync(p).flatMap((x) => keyValues(path.join(p, x), depth + 1)) : []; if (!st.isFile() || st.size > 65_536) return [];
  const t = fs.readFileSync(p, 'utf8').trim(); if (!/\s|[{}"]/.test(t)) return t.length >= 8 ? [t] : []; return [...t.matchAll(/(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}/g)].map((m) => m[0]).filter((x) => /\d/.test(x) && /[A-Za-z]/.test(x) && !x.startsWith('/'));
}
export interface RunningAgent { child: ChildProcess; exit: Promise<number>; stop: () => void }
export async function launchAgent(c: AgentRoomConfig, o: { secret?: string[]; stdio?: StdioOptions; say?: (s: string) => void; filter?: Partial<FilterOptions>; env?: NodeJS.ProcessEnv } = {}): Promise<RunningAgent> {
  if (process.platform !== 'linux') throw new AgentRoomError('an agent room needs Linux. On this system run the agent on another computer or in a virtual machine');
  if (!c.command.length) throw new AgentRoomError('no command: name the program of the agent');
  const from = o.env ?? process.env; const say = o.say ?? (() => {}); const ticket = readPrivate((c.ticketFile ?? c.keyFile)!), named0 = c.sessionFile ? readPrivate(c.sessionFile) : undefined;
  const missing = c.passEnv.filter((k) => from[k] === undefined); if (missing.length) throw new AgentRoomError(`passEnv: ${missing.join(', ')} is not set`);
  const client = new EngineClient(c.engineSocket); const holder = new CredentialHolder(client, { ticket, sessionId: named0, onLost: (w) => say(w) }); const engine = new CredentialedEngine(client, holder); const session = () => holder.credential?.sessionId ?? ''; let link = ''; const servers: net.Server[] = []; const ends: Array<() => void> = [];
  const close = () => { for (const e of ends.splice(0)) e(); for (const s of servers) s.close(); if (link) fs.rmSync(link, { recursive: true, force: true }); holder.close(); void client.close(); };
  try {
    let named: string[], keys: string[]; try { ({ secret: named, keys } = await client.places()); } catch (e) { throw new AgentRoomError(`AIF does not answer at ${c.engineSocket} (${(e as Error).message}). Start AIF first`); }
    const places = checkPlaces(c, [...named, ...(o.secret ?? [])]);
    const found = privateFilesIn(c.workspace); if (found.length) throw new AgentRoomError(`the workspace holds ${found.length} file(s) that look like a key or sign-in: ${found.slice(0, 5).join(', ')}. The agent could read them. Move them out of ${c.workspace}`);
    for (const h of c.hosts) { if (h.credential) { h.credential.value = readPrivate(h.credential.file); if (!/^[\x21-\x7e]{8,8192}$/.test(h.credential.value)) throw new AgentRoomError(`${h.credential.file} must hold one value of 8 or more characters`); } if (h.caFile) h.ca = fs.readFileSync(h.caFile, 'utf8'); }
    for (const x of (o.stdio === undefined || o.stdio === 'inherit') ? [0, 1, 2] : []) try { if (fs.fstatSync(x).isDirectory()) throw new AgentRoomError('input and output of the agent cannot be a folder'); } catch (e) { if (e instanceof AgentRoomError) throw e; }
    link = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-link-')); fs.chmodSync(link, 0o700); const { account } = places;
    const listen = async (s: net.Server, name: string) => { const p = path.join(link, name); await new Promise<void>((ok, no) => { s.once('error', no); s.listen(p, ok); }); servers.push(s); if (account) fs.chownSync(p, account.uid, account.gid); };
    await listen(net.createServer((s) => { s.on('error', () => s.destroy()); const g = createMcpGateway(engine, { sessionId: session() }); s.on('close', () => { void g.close(); }); void g.connect(new StdioServerTransport(s, s)); ends.push(() => s.destroy()); }), 'mcp.sock');
    const upstream = c.upstreamProxy === 'env' ? from.HTTPS_PROXY ?? from.https_proxy : c.upstreamProxy; if (c.upstreamProxy === 'env' && !upstream) throw new AgentRoomError("upstreamProxy is 'env', but HTTPS_PROXY is not set");
    if (c.hosts.length) {
      const f = createFilter({ hosts: c.hosts, upstream, permit: () => engine.outboundPermit(session()), record: async (l) => { if (l.refused) say(`refused: ${l.method} ${l.host}${l.path} (${l.refused})`); await engine.outboundRecord(session(), l); }, ...o.filter });
      const known = f.inspector.known; known.secret(ticket); for (const h of c.hosts) if (h.credential) known.secret(h.credential.value);
      for (const p of keys) for (const k of keyValues(p)) known.secret(k);
      let size = 0; for (const p of c.confidential) { size += fs.statSync(p).size; if (size > 20_000_000) throw new AgentRoomError('confidential: more than 20 MB in all'); known.file(fs.readFileSync(p, 'utf8')); }
      fs.writeFileSync(path.join(link, 'ca.pem'), f.ca, { mode: 0o444 }); f.server.on('connection', (s) => ends.push(() => s.destroy())); await listen(f.server, 'net.sock'); }
    if (account) fs.chownSync(link, account.uid, account.gid);
    const CA = '/aif/ca.pem'; const proxy: Record<string, string> = c.hosts.length ? { NODE_EXTRA_CA_CERTS: CA, SSL_CERT_FILE: CA, REQUESTS_CA_BUNDLE: CA, CURL_CA_BUNDLE: CA, GIT_SSL_CAINFO: CA,  HTTPS_PROXY: 'http://127.0.0.1:3128', https_proxy: 'http://127.0.0.1:3128', HTTP_PROXY: 'http://127.0.0.1:3128', NO_PROXY: 'localhost,127.0.0.1', no_proxy: 'localhost,127.0.0.1' } : {};
    // The gate: the first program of the room waits here. The engine examines it from outside and issues the credential to it; only then may the agent start.
    let began: (n: number) => void = () => {}; const child0 = new Promise<number>((ok) => (began = ok)); let opened = false; let why = 'the room did not start'; let kill = () => {};
    await listen(net.createServer((s) => { s.on('error', () => s.destroy()); if (opened) { s.destroy(); return; } opened = true; void child0.then((n) => client.enterRoom(firstInRoom(n), c.workspace, ticket)).then(() => holder.enroll()).then(() => { why = ''; s.end('go\n'); }, (e) => { why = (e as Error).message; s.destroy(); kill(); }); }), 'gate.sock');
    const r = agentRoom({ link, workspace: c.workspace, programs: c.programs, hidden: places.secret, account, command: c.command,
      env: { HOME: '/home/agent', USER: 'agent', LANG: 'C.UTF-8', ...(from.TERM ? { TERM: from.TERM } : {}), ...proxy, ...Object.fromEntries(c.passEnv.map((k) => [k, from[k]!])), ...c.env } });
    // detached = a session of its own: the agent cannot type into the owner's terminal
    const child = spawn(r.command, r.args, { env: r.env, cwd: '/', stdio: o.stdio ?? 'inherit', detached: true });
    kill = () => child.kill('SIGKILL'); if (child.pid) began(child.pid);
    const exit = new Promise<number>((ok) => { child.on('error', () => ok(127)); child.on('close', (code) => ok(code ?? 137)); }).then((x) => { r.cleanup(); close(); if (why) { say(`the agent was not started: ${why}`); return 2; } return x; });
    return { child, exit, stop: () => child.kill('SIGKILL') };
  } catch (e) { close(); throw e; }
}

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
import type { AgentRoomConfig, HostRule } from './config.ts';
import { createFilter } from './filter.ts';
import type { FilterOptions } from './filter.ts';
import { Known } from './outbound.ts';
import type { SealedKnown } from './outbound.ts';
import { agentRoom } from './room.ts';
import { firstInRoom } from './verify.ts';

/** The key values in a key file of AIF: the whole file when it is one value, otherwise every long random-looking value in it. Never from settings files: a path is no secret. */
export function keyValues(p: string, depth = 0): string[] {
  let st: fs.Stats; try { st = fs.statSync(p); } catch { return []; } if (st.isDirectory()) return depth < 3 ? fs.readdirSync(p).flatMap((x) => keyValues(path.join(p, x), depth + 1)) : []; if (!st.isFile() || st.size > 65_536) return [];
  const t = fs.readFileSync(p, 'utf8').trim(); if (!/\s|[{}"]/.test(t)) return t.length >= 8 ? [t] : []; return [...t.matchAll(/(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}/g)].map((m) => m[0]).filter((x) => /\d/.test(x) && /[A-Za-z]/.test(x) && !x.startsWith('/'));
}
export interface RunningAgent { child: ChildProcess; exit: Promise<number>; stop: () => void }
export interface LaunchOptions { secret?: string[]; stdio?: StdioOptions; say?: (s: string) => void; filter?: Partial<FilterOptions>; env?: NodeJS.ProcessEnv }
/** What the gate of a room has to know. Read by whoever may read the owner's files; the gate itself opens no file of the owner. */
export interface GateMaterial { ticket: string; sessionId?: string; workspace: string; hosts: HostRule[]; upstream?: string; known: string[]; /** AIF's keys and provider passwords, recognisable but not readable */ sealed?: SealedKnown; confidential: string[] }
const CA = '/aif/ca.pem';
const sealedKeys = (files: string[]): SealedKnown => { const k = new Known(); for (const v of files.flatMap((p) => keyValues(p))) k.secret(v); return k.seal(); };

/** Everything that can refuse the start before anything runs. */
export async function collect(c: AgentRoomConfig, client: EngineClient, o: LaunchOptions = {}): Promise<{ m: GateMaterial; places: ReturnType<typeof checkPlaces>; env: Record<string, string> }> {
  if (process.platform !== 'linux') throw new AgentRoomError('an agent room needs Linux. On this system run the agent on another computer or in a virtual machine');
  if (!c.command.length) throw new AgentRoomError('no command: name the program of the agent');
  const from = o.env ?? process.env; const ticket = readPrivate((c.ticketFile ?? c.keyFile)!), sessionId = c.sessionFile ? readPrivate(c.sessionFile) : undefined;
  const missing = c.passEnv.filter((k) => from[k] === undefined); if (missing.length) throw new AgentRoomError(`passEnv: ${missing.join(', ')} is not set`);
  let named: string[], keys: string[]; try { ({ secret: named, keys } = await client.places()); } catch (e) { throw new AgentRoomError(`AIF does not answer at ${c.engineSocket} (${(e as Error).message}). Start AIF first`); }
  const places = checkPlaces(c, [...named, ...(o.secret ?? [])]);
  const found = privateFilesIn(c.workspace); if (found.length) throw new AgentRoomError(`the workspace holds ${found.length} file(s) that look like a key or sign-in: ${found.slice(0, 5).join(', ')}. The agent could read them. Move them out of ${c.workspace}`);
  for (const h of c.hosts) { if (h.credential) { h.credential.value = readPrivate(h.credential.file); if (!/^[\x21-\x7e]{8,8192}$/.test(h.credential.value)) throw new AgentRoomError(`${h.credential.file} must hold one value of 8 or more characters`); } if (h.caFile) h.ca = fs.readFileSync(h.caFile, 'utf8'); }
  for (const x of (o.stdio === undefined || o.stdio === 'inherit') ? [0, 1, 2] : []) try { if (fs.fstatSync(x).isDirectory()) throw new AgentRoomError('input and output of the agent cannot be a folder'); } catch (e) { if (e instanceof AgentRoomError) throw e; }
  const upstream = c.upstreamProxy === 'env' ? from.HTTPS_PROXY ?? from.https_proxy : c.upstreamProxy; if (c.upstreamProxy === 'env' && !upstream) throw new AgentRoomError("upstreamProxy is 'env', but HTTPS_PROXY is not set");
  let size = 0; const confidential = c.hosts.length ? c.confidential.map((p) => { size += fs.statSync(p).size; if (size > 20_000_000) throw new AgentRoomError('confidential: more than 20 MB in all'); return fs.readFileSync(p, 'utf8'); }) : [];
  const proxy: Record<string, string> = c.hosts.length ? { NODE_EXTRA_CA_CERTS: CA, SSL_CERT_FILE: CA, REQUESTS_CA_BUNDLE: CA, CURL_CA_BUNDLE: CA, GIT_SSL_CAINFO: CA, HTTPS_PROXY: 'http://127.0.0.1:3128', https_proxy: 'http://127.0.0.1:3128', HTTP_PROXY: 'http://127.0.0.1:3128', NO_PROXY: 'localhost,127.0.0.1', no_proxy: 'localhost,127.0.0.1' } : {};
  return { places, m: { ticket, sessionId, workspace: c.workspace, hosts: c.hosts, upstream, known: c.hosts.length ? [ticket, ...c.hosts.flatMap((h) => (h.credential ? [h.credential.value] : []))] : [], ...(c.hosts.length ? { sealed: sealedKeys(keys) } : {}), confidential },
    env: { HOME: '/home/agent', USER: 'agent', LANG: 'C.UTF-8', ...(from.TERM ? { TERM: from.TERM } : {}), ...proxy, ...Object.fromEntries(c.passEnv.map((k) => [k, from[k]!])), ...c.env } };
}
export interface Gate { /** the room's first process, once it runs */ room(first: number): void; /** why the agent was not started; empty when it was */ why(): string; close(): void }
/**
 * The two ways out of a room (AIF's tools, and the filter for listed hosts) and its entrance. Ticket and credential stay here, outside the room.
 * `own`: gives a socket to the account of the agent. `kill`: ends the room when it is refused.
 */
export async function openGate(m: GateMaterial, client: EngineClient, link: string, o: { own: (p: string) => void; kill: () => void; say: (s: string) => void; filter?: Partial<FilterOptions> }): Promise<Gate> {
  const holder = new CredentialHolder(client, { ticket: m.ticket, sessionId: m.sessionId, onLost: (w) => o.say(w) }), engine = new CredentialedEngine(client, holder); const session = () => holder.credential?.sessionId ?? ''; const servers: net.Server[] = [], ends: Array<() => void> = [];
  const close = () => { for (const e of ends.splice(0)) e(); for (const s of servers) s.close(); holder.close(); void client.close(); };
  const listen = async (s: net.Server, name: string) => { const p = path.join(link, name); await new Promise<void>((ok, no) => { s.once('error', no); s.listen(p, ok); }); servers.push(s); o.own(p); };
  let began: (n: number) => void = () => {}; const first = new Promise<number>((ok) => (began = ok)); let opened = false, why = 'the room did not start';
  try {
    await listen(net.createServer((s) => { s.on('error', () => s.destroy()); const g = createMcpGateway(engine, { sessionId: session() }); s.on('close', () => { void g.close(); }); void g.connect(new StdioServerTransport(s, s)); ends.push(() => s.destroy()); }), 'mcp.sock');
    if (m.hosts.length) {
      const f = createFilter({ hosts: m.hosts, upstream: m.upstream, permit: () => engine.outboundPermit(session()), record: async (l) => { if (l.refused) o.say(`refused: ${l.method} ${l.host}${l.path} (${l.refused})`); await engine.outboundRecord(session(), l); }, ...o.filter });
      for (const k of m.known) f.inspector.known.secret(k); if (m.sealed) f.inspector.known.recognise(m.sealed); for (const t of m.confidential) f.inspector.known.file(t);
      fs.writeFileSync(path.join(link, 'ca.pem'), f.ca, { mode: 0o444 }); f.server.on('connection', (s) => ends.push(() => s.destroy())); await listen(f.server, 'net.sock'); }
    // The gate: the first program of the room waits here. The room is examined from outside, and the credential is issued to it; only then may the agent start.
    await listen(net.createServer((s) => { s.on('error', () => s.destroy()); if (opened) { s.destroy(); return; } opened = true; void first.then((n) => client.enterRoom(n, m.workspace, m.ticket)).then(() => holder.enroll()).then(() => { why = ''; s.end('go\n'); }, (e) => { why = (e as Error).message; s.destroy(); o.kill(); }); }), 'gate.sock');
  } catch (e) { close(); throw e; }
  return { room: (n) => began(n), why: () => why, close };
}
/** Everything in one process and under one account: for an engine without a boundary, so only with a development exception. The real way is `boundary/main.ts agent`. */
export async function launchAgent(c: AgentRoomConfig, o: LaunchOptions = {}): Promise<RunningAgent> {
  const say = o.say ?? (() => {}); const client = new EngineClient(c.engineSocket); let link = '', gate: Gate | undefined, kill = () => {}; const close = () => { gate?.close(); void client.close(); if (link) fs.rmSync(link, { recursive: true, force: true }); };
  try {
    const { m, places, env } = await collect(c, client, o); const { account } = places; link = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-link-')); fs.chmodSync(link, 0o700);
    gate = await openGate(m, client, link, { say, filter: o.filter, kill: () => kill(), own: (p) => { if (account) fs.chownSync(p, account.uid, account.gid); } }); if (account) fs.chownSync(link, account.uid, account.gid);
    const r = agentRoom({ link, workspace: c.workspace, programs: c.programs, hidden: places.secret, account, command: c.command, env });
    // detached = a session of its own: the agent cannot type into the owner's terminal
    const child = spawn(r.command, r.args, { env: r.env, cwd: '/', stdio: o.stdio ?? 'inherit', detached: true }); kill = () => child.kill('SIGKILL'); const g = gate;
    if (child.pid) void waitForFirst(child.pid).then((n) => g.room(n), () => child.kill('SIGKILL'));
    const exit = new Promise<number>((ok) => { child.on('error', () => ok(127)); child.on('close', (code) => ok(code ?? 137)); }).then((x) => { const why = g.why(); r.cleanup(); close(); if (why) { say(`the agent was not started: ${why}`); return 2; } return x; });
    return { child, exit, stop: () => child.kill('SIGKILL') };
  } catch (e) { close(); throw e; }
}
/** The command line of the program that waits at the gate. Helpers that build the room (mount) name the same file, and are gone a moment later. */
export const waitsAtGate = (cmdline: string): boolean => /^\/aif\/node\0(--no-warnings\0)?\/aif\/entry\.mjs\0/.test(cmdline);
/** The first program under the agent's account: it exists a moment after the room was started, and waits at the gate. */
export async function waitForFirst(child: number, ms = 15_000): Promise<number> {
  for (const end = Date.now() + ms; ;) { try { const n = firstInRoom(child); if (waitsAtGate(fs.readFileSync(`/proc/${n}/cmdline`, 'utf8'))) return n; } catch { /* not yet */ } if (Date.now() > end) throw new AgentRoomError('the room did not start'); await new Promise((r) => setTimeout(r, 25)); }
}

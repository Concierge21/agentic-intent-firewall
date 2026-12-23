import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { acquireLock } from '../host/lock.ts';
import { RoomNotVerified, roomAlive, verifyRoom } from '../agent-room/verify.ts';
import type { VerifiedRoom } from '../agent-room/verify.ts';
import { sha256 } from '../crypto.ts';
import { modeTooOpen } from '../platform.ts';
import { AifError } from '../types.ts';
import { MAX_REQUEST_FRAME, lineReader } from './protocol.ts';
import type { AgentEngine } from './protocol.ts';

export interface EngineOwnerOptions { socketPath: string; maxInflight?: number; maxInflightPerConnection?: number; maxConnections?: number; /** a client that does not read its replies for this long is disconnected */ stallMs?: number; /** files and folders of AIF; an agent room checks that the agent sees none of them */ secret?: string[]; /** those of them that hold keys and passwords: their values must not leave a room */ keys?: string[]; /** the keeper's look at a room, when this engine is inside the boundary; otherwise the engine looks itself */ boundary?: { verify(pid: number, workspace: string, secret: string[]): Promise<VerifiedRoom>; alive(r: VerifiedRoom): boolean; end(r: VerifiedRoom): void } }
export interface EngineOwner { socketPath: string; stats(): { connections: number; inflight: number; refused: number }; close(o?: { drainMs?: number }): Promise<void> }

const STR = ['apiKey', 'sessionId', 'tool'] as const, OPT = ['idempotencyKey', 'approvalId', 'requestId'] as const;
/** Strict shape: an unknown field (for example a claim to act for somebody else) is refused, never ignored. */
function request(p: any): any {
  if (!p || typeof p !== 'object' || Array.isArray(p)) throw new AifError('INVALID', 'request must be an object');
  for (const k of Object.keys(p)) if (k !== 'args' && !(STR as readonly string[]).includes(k) && !(OPT as readonly string[]).includes(k)) throw new AifError('INVALID', `unknown field '${k.slice(0, 40)}'`);
  for (const k of STR) if (typeof p[k] !== 'string') throw new AifError('INVALID', `'${k}' must be a string`);
  for (const k of OPT) if (p[k] !== undefined && typeof p[k] !== 'string') throw new AifError('INVALID', `'${k}' must be a string`);
  if (!p.args || typeof p.args !== 'object' || Array.isArray(p.args)) throw new AifError('INVALID', "'args' must be an object");
  return p;
}

/**
 * Serves `engine` on a Unix socket. The socket's directory must already exist, belong to this user and be closed to everybody else
 * (0700): that, not the socket mode, is what keeps other accounts out. Refuses to start when another owner is alive.
 */
export async function serveEngine(engine: AgentEngine, o: EngineOwnerOptions): Promise<EngineOwner> {
  const socketPath = path.resolve(o.socketPath), dir = path.dirname(socketPath); const st = fs.lstatSync(dir);
  if (!st.isDirectory() || modeTooOpen(st.mode, 0o077) || (typeof process.getuid === 'function' && st.uid !== process.getuid()))
    throw new AifError('CONFIG', `ENGINE_SOCKET_INSECURE: ${dir} must be a directory owned by this user with mode 0700`);
  const lock = acquireLock(socketPath + '.lock'); if (!lock) throw new AifError('CONFLICT', 'ENGINE_ALREADY_OWNED: another process already serves this engine socket');
  const max = o.maxInflight ?? 256, perConn = o.maxInflightPerConnection ?? 64;
  const alive = (r: VerifiedRoom) => (o.boundary ? o.boundary.alive(r) : roomAlive(r));
  const conns = new Set<net.Socket>(); let inflight = 0, refused = 0, closing = false; let idle: (() => void) | undefined;
  const server = net.createServer((c) => {
    if (closing) { c.destroy(); return; }
    conns.add(c); let mine = 0;
    // Whoever reaches this socket runs under AIF's account. Only a room that this engine has examined itself counts as another place.
    let room: VerifiedRoom | undefined, was = false, name = '', watch: NodeJS.Timeout | undefined;
    const place = () => { if (room && !alive(room)) room = undefined; return room ? 'room' as const : was ? 'room-ended' as const : 'same-account' as const; };
    // A client that sends but never reads must not make the owner hold its replies without limit: stop reading until it catches up.
    let stalled: NodeJS.Timeout | undefined;
    const send = (m: unknown) => {
      if (c.destroyed || c.write(JSON.stringify(m) + '\n') || stalled) return;
      c.pause(); stalled = setTimeout(() => c.destroy(), o.stallMs ?? 30_000);
    };
    c.on('drain', () => { clearTimeout(stalled); stalled = undefined; c.resume(); });
    c.on('error', () => { /* the close event follows */ }); c.on('close', () => { clearTimeout(stalled); clearInterval(watch); conns.delete(c); });
    c.on('data', lineReader(MAX_REQUEST_FRAME, (line) => {
      let f: any; try { f = JSON.parse(line); } catch { c.destroy(); return; }
      const i = f?.i; if (!Number.isSafeInteger(i)) { c.destroy(); return; }
      if (closing || inflight >= max || mine >= perConn) { refused++; send({ i, e: { code: closing ? 'ENGINE_STOPPING' : 'ENGINE_BUSY', message: 'nothing was started' } }); return; }
      inflight++; mine++;
      void (async () => {
        try {
          const id = f.p?.apiKey, of = f.p?.sessionId; const need = () => { if (typeof id !== 'string' || typeof of !== 'string') throw new AifError('INVALID', `${f.m} needs apiKey and sessionId`); };
          // Every operation of an agent, without exception: where it runs decides whether it is heard, and which credential counts
          let from = ''; if (f.m !== 'places' && f.m !== 'room') { if (!engine.agentCalledFrom) throw new AifError('AGENT_NOT_ISOLATED', 'this engine cannot check where an agent runs'); from = engine.agentCalledFrom(id, place(), name); }
          if (f.m === 'places') send({ i, r: { secret: o.secret ?? [], keys: o.keys ?? [] } });
          else if (f.m === 'room') {
            if (!Number.isSafeInteger(f.p?.pid) || typeof f.p?.workspace !== 'string') throw new AifError('INVALID', 'room needs pid and workspace');
            const who = engine.agentOfRoom?.(id); room = undefined; was = true; clearInterval(watch); let seen: VerifiedRoom; try { const hide = [...(o.secret ?? []), dir]; seen = o.boundary ? await o.boundary.verify(f.p.pid, f.p.workspace, hide) : verifyRoom(f.p.pid, f.p.workspace, hide); room = seen; } catch (e) { if (!(e instanceof RoomNotVerified)) throw e; engine.agentRoomVerified?.(id, false, e.message); throw new AifError('ROOM_NOT_VERIFIED', `the agent room was examined and refused: ${e.message}`); }
            name = sha256([f.p.workspace, room.pid, room.started].join('\0')).slice(0, 24); engine.agentRoomVerified?.(id, true, ''); send({ i, r: null });
            // Suspended, stopped or over: the room ends, not only its access. The launcher has no part in this.
            if (who && engine.agentMayRun) watch = setInterval(() => { let go = false; try { go = engine.agentMayRun!(who); } catch { /* cannot be known: stop */ } if (go) return; clearInterval(watch); room = undefined; if (alive(seen)) o.boundary?.end(seen); c.destroy(); }, 1000).unref();
          }
          else if (f.m === 'outbound' && engine.agentOutboundPermit) { need(); send({ i, r: await engine.agentOutboundPermit(id, of, from) }); }
          else if (f.m === 'outbound-record' && engine.agentOutboundRecord) { need(); await engine.agentOutboundRecord(id, of, f.p.what, from); send({ i, r: null }); }
          else if (f.m === 'submit') send({ i, r: await engine.submit(request(f.p), from) });
          else if (f.m === 'catalog') { if (typeof f.p?.apiKey !== 'string' || typeof f.p?.sessionId !== 'string') throw new AifError('INVALID', 'catalog needs apiKey and sessionId'); send({ i, r: await engine.agentToolCatalog(f.p.apiKey, f.p.sessionId, from) }); }
          else if ((f.m === 'enroll' && engine.enrollAgent) || (f.m === 'renew' && engine.renewAgent)) {
            if ([id, f.p?.publicKey, f.p?.possession].some((x) => typeof x !== 'string') || (of !== undefined && typeof of !== 'string')) throw new AifError('INVALID', `${f.m} needs apiKey, publicKey and possession`); const k = { publicKey: f.p.publicKey, possession: f.p.possession };
            send({ i, r: f.m === 'enroll' ? await engine.enrollAgent!(id, { ...k, sessionId: of }, from) : await engine.renewAgent!(id, k, from) });
          }
          else throw new AifError('INVALID', 'unknown operation');
        } catch (e) { send({ i, e: e instanceof AifError ? { code: e.code, message: e.message } : { code: 'INTERNAL', message: 'internal error' } }); }   // no internal detail crosses the socket
        finally { inflight--; mine--; if (!inflight) idle?.(); }
      })();
    }, () => c.destroy()));
  });
  server.maxConnections = o.maxConnections ?? 128;
  try {
    fs.rmSync(socketPath, { force: true });                            // we hold the lock, so a socket file left here belongs to a dead owner
    await new Promise<void>((ok, err) => { server.once('error', err); server.listen(socketPath, () => { server.off('error', err); ok(); }); });
    fs.chmodSync(socketPath, 0o600);
  } catch (e) { server.close(); lock.release(); throw e; }
  return {
    socketPath, stats: () => ({ connections: conns.size, inflight, refused }),
    async close({ drainMs = 10_000 } = {}) {
      if (closing) return; closing = true;
      const done = new Promise<void>((r) => server.close(() => r()));
      if (inflight) await new Promise<void>((r) => { const t = setTimeout(r, drainMs); idle = () => { clearTimeout(t); r(); }; });
      for (const c of conns) c.end(() => c.destroy());
      await done; lock.release();
    },
  };
}

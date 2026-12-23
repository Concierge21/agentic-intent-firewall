/**
 * The engine's side of the boundary. The engine never takes the keeper's start as proof by itself: it looks at its own state as the kernel reports it, and then
 * waits for the result of the attacks the keeper runs from outside. Only then does it accept agents. A variable alone changes nothing.
 */
import fs from 'node:fs';
import { AifError } from '../types.ts';
import { RoomNotVerified } from '../agent-room/verify.ts';
import type { VerifiedRoom } from '../agent-room/verify.ts';

export interface EngineBoundary { attacks: number; /** the keeper looks at a room; this process has no right to */ verify(pid: number, workspace: string, secret: string[]): Promise<VerifiedRoom>; alive(r: VerifiedRoom): boolean; /** ends every process of a room */ end(r: VerifiedRoom): void }
interface Look { status?: string; owner?: number; euid?: number; platform?: string }
/** What this process can check about itself. Empty when all is as it has to be. */
export function ownProblems(o: Look = {}): string[] {
  if ((o.platform ?? process.platform) !== 'linux') return ['this system has no boundary that AIF can verify'];
  const st = o.status ?? fs.readFileSync('/proc/self/status', 'utf8'), f = (k: string) => new RegExp(`^${k}:[ \\t]*(.*)$`, 'm').exec(st)?.[1] ?? ''; const p: string[] = [];
  if ((o.euid ?? process.geteuid!()) === 0 || f('Uid').split(/\s+/).some((u) => Number(u) === 0)) p.push('the engine runs as administrator'); if (new Set(f('Uid').split(/\s+/)).size !== 1) p.push('the engine could switch its account');
  for (const k of ['CapEff', 'CapPrm', 'CapBnd', 'CapAmb', 'CapInh']) if (!/^0+$/.test(f(k))) p.push(`the engine has administrator powers (${k})`); if (f('NoNewPrivs') !== '1') p.push('the engine could gain powers'); if (f('Groups').trim()) p.push('the engine belongs to other groups');
  // Linux gives the files of an undumpable process to root: other programs of this account cannot open them
  if ((o.owner ?? fs.statSync('/proc/self/environ').uid) !== 0) p.push('programs of the same account could read the memory of the engine'); return p;
}
const started = (pid: number) => { const s = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'), f = s.slice(s.lastIndexOf(')') + 2).split(' '); return { state: f[0], started: f[19] }; };
/** Undefined when this engine was not started by a keeper. Throws when it was, and anything is not as it should be. */
export async function enterBoundary(o: { timeoutMs?: number; own?: () => string[] } = {}): Promise<EngineBoundary | undefined> {
  if (process.env.AIF_BOUNDARY !== '1') return undefined; delete process.env.AIF_BOUNDARY; const no = (m: string): never => { throw new AifError('BOUNDARY', `the boundary around the engine is not in place: ${m}`); };
  if (!process.send) return no('there is no keeper'); const mine = (o.own ?? ownProblems)(); if (mine.length) return no(mine.join('; '));
  let n = 0; const wait = new Map<number, { ok: (r: VerifiedRoom) => void; no: (e: Error) => void }>(); let sealed: (m: { problems: string[]; attacks: number }) => void = () => {};
  process.on('message', (m: any) => { if (m?.t === 'sealed') sealed(m); else if (m?.t === 'room') { const w = wait.get(m.n); wait.delete(m.n); if (m.room) w?.ok(m.room); else w?.no(new RoomNotVerified(String(m.error ?? 'it could not be examined'))); } });
  process.on('disconnect', () => { process.stderr.write('aif: the keeper is gone; stopping\n'); process.exit(3); });      // and Linux ends this process with it anyway
  const s = await new Promise<{ problems: string[]; attacks: number }>((ok, bad) => { const t = setTimeout(() => bad(new AifError('BOUNDARY', 'the keeper did not answer')), o.timeoutMs ?? 60_000); sealed = (m) => { clearTimeout(t); ok(m); }; process.send!({ t: 'hello' }); });
  if (!Array.isArray(s.problems) || s.problems.length || !(s.attacks > 0)) return no((s.problems ?? []).join('; ') || 'it was not tested');
  return { attacks: s.attacks,
    verify: (pid, workspace, secret) => new Promise((ok, bad) => { const i = ++n; wait.set(i, { ok, no: bad }); process.send!({ t: 'verify', n: i, pid, workspace, secret }); setTimeout(() => { if (wait.delete(i)) bad(new RoomNotVerified('the keeper did not answer')); }, 15_000).unref(); }),
    alive: (r) => { try { const x = started(r.pid); return x.started === r.started && x.state !== 'Z' && x.state !== 'X'; } catch { return false; } },     // same number and same start: the same process, and it cannot leave its room
    end: (r) => { process.send!({ t: 'end', pid: r.pid, started: r.started }); } };
}

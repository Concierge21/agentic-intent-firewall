/**
 * The engine's own look at an agent room, from outside, through /proc. The launcher's word is not enough: a room with a mistake in it, a missing
 * filter or a room that has ended is refused. Checked in full when the launcher reports the room, and in short at every later call.
 * It is no proof against someone who already runs under AIF's account: they hold the keys and need no agent.
 */
import fs from 'node:fs';

export interface VerifiedRoom { pid: number; started: string; ns: string }
export class RoomNotVerified extends Error {}
const no = (m: string): never => { throw new RoomNotVerified(m); };
const NS = ['mnt', 'pid', 'net', 'ipc', 'uts'] as const;
const stat = (pid: number) => { const s = fs.readFileSync(`/proc/${pid}/stat`, 'utf8'); const f = s.slice(s.lastIndexOf(')') + 2).split(' '); return { state: f[0], started: f[19] }; };
const nsOf = (pid: number | 'self') => NS.map((n) => fs.readlinkSync(`/proc/${pid}/ns/${n}`));
/** Writable places of a room besides the workspace. Device files are single files. */
const WRITABLE = /^(\/proc|\/tmp|\/home\/agent|\/aif\/link|\/dev\/(shm|null|zero|full|random|urandom))$/;
const unescape = (s: string) => s.replace(/\\([0-7]{3})/g, (_, o) => String.fromCharCode(parseInt(o, 8)));

/** `taken`: accounts that belong to AIF. A room never runs under one of them. */
export function verifyRoom(pid: number, workspace: string, secret: string[], taken: Array<{ uid: number; gid: number }> = []): VerifiedRoom {
  if (process.platform !== 'linux') no('agent rooms can be verified on Linux only');
  if (!Number.isSafeInteger(pid) || pid < 2) no('no such process');
  try {
    const st = Object.fromEntries(fs.readFileSync(`/proc/${pid}/status`, 'utf8').split('\n').map((l) => [l.split(':')[0], l.slice(l.indexOf(':') + 1).trim()])); const before = stat(pid);
    const uids = [...st.Uid.split(/\s+/), ...st.Gid.split(/\s+/)].map(Number), me = process.getuid!(); const sameUser = fs.readlinkSync(`/proc/${pid}/ns/user`) === fs.readlinkSync('/proc/self/ns/user');
    if (uids.some((u) => u === 0) && me === 0) no('it runs as administrator'); if ((uids[0] === me && sameUser) || taken.some((t) => uids.slice(0, 4).includes(t.uid) || uids.slice(4).includes(t.gid))) no("it runs under AIF's own account"); if (new Set(uids.slice(0, 4)).size !== 1) no('it could switch its account');
    if (me === 0 && st.Groups && st.Groups.split(/\s+/).some((g) => Number(g) === 0)) no('it is in the administrator group');
    for (const k of ['CapEff', 'CapPrm', 'CapInh', 'CapAmb', ...(sameUser ? ['CapBnd'] : [])]) if (!/^0+$/.test(st[k])) no(`it has administrator powers (${k})`);
    if (st.NoNewPrivs !== '1') no('it could gain powers'); if (st.Seccomp !== '2') no('the filter for system calls is missing');
    const mine = nsOf('self'), its = nsOf(pid); NS.forEach((n, i) => { if (mine[i] === its[i]) no(`it shares '${n}' with AIF`); });
    const cards = fs.readFileSync(`/proc/${pid}/net/dev`, 'utf8').split('\n').slice(2).map((l) => l.split(':')[0].trim()).filter(Boolean); if (cards.some((c) => c !== 'lo')) no(`it has a network (${cards.join(', ')})`);
    for (const l of fs.readFileSync(`/proc/${pid}/mountinfo`, 'utf8').split('\n').filter(Boolean)) {
      const f = l.split(' '), at = unescape(f[4]), rw = f[5].split(',').includes('rw') && l.split(' - ')[1].split(' ')[2].split(',').includes('rw');
      if (rw && at !== workspace && !WRITABLE.test(at)) no(`it can write to ${at}`);
    }
    for (const s of secret) if (fs.existsSync(`/proc/${pid}/root${s}`)) no(`it can see ${s}`);
    for (const fd of fs.readdirSync(`/proc/${pid}/fd`)) { let t = ''; try { t = fs.readlinkSync(`/proc/${pid}/fd/${fd}`); } catch { continue; } if (t.startsWith('/') && secret.some((s) => t === s || t.startsWith(s + '/'))) no('it holds an open file of AIF'); }
    const after = stat(pid); if (after.started !== before.started) no('it ended'); return { pid, started: after.started, ns: its.join() };
  } catch (e) { if (e instanceof RoomNotVerified) throw e; return no(`it could not be examined (${(e as NodeJS.ErrnoException).code ?? 'unreadable'})`); }
}
/** Still the same room, and still running? Cheap: at every call. */
export function roomAlive(r: VerifiedRoom): boolean { try { const s = stat(r.pid); return s.started === r.started && s.state !== 'Z' && s.state !== 'X' && nsOf(r.pid).join() === r.ns; } catch { return false; } }

/** The first program inside the room that belongs to launcher process `child`: the only child of the room's process 1. */
export function firstInRoom(child: number): number {
  const kids = new Map<number, number[]>(); for (const x of fs.readdirSync('/proc')) if (/^\d+$/.test(x)) try { const s = fs.readFileSync(`/proc/${x}/stat`, 'utf8'); const pp = Number(s.slice(s.lastIndexOf(')') + 2).split(' ')[1]); kids.set(pp, [...(kids.get(pp) ?? []), Number(x)]); } catch { /* gone */ }
  const init = kids.get(child) ?? []; if (init.length !== 1) no('the room has not started'); const first = kids.get(init[0]) ?? []; if (first.length !== 1) no('the room did not start as expected'); return first[0];
}

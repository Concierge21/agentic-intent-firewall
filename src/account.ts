/**
 * AUD-2, what remains (case B2): a program under AIF's own user account can read AIF's keys and provider passwords and go around AIF. No code inside AIF can
 * stop that; only an account of its own can. This looks whether AIF has one. It is an observation, not a protection: a program that starts later, or only for a
 * moment, is not seen. The protection is the account (deploy/linux/aif.service), and AIF_REQUIRE_OWN_ACCOUNT=1 makes AIF refuse to start without it.
 */
import fs from 'node:fs';
import { AifError } from './types.ts';

export interface AccountPosture { state: 'own' | 'shared' | 'administrator' | 'unknown'; /** other programs under this account right now */ others: number; examples: string[]; loginPossible?: boolean; note: string }
interface Look { uid?: number; pid?: number; platform?: NodeJS.Platform; list?: () => string[]; read?: (f: string) => string }
const field = (s: string, k: string) => new RegExp(`^${k}:\\s*(.*)$`, 'm').exec(s)?.[1] ?? '';

export function accountPosture(o: Look = {}): AccountPosture {
  const platform = o.platform ?? process.platform, read = o.read ?? ((f: string) => fs.readFileSync(f, 'utf8')), uid = o.uid ?? process.geteuid?.(), me = o.pid ?? process.pid;
  if (platform !== 'linux' || uid === undefined) return { state: 'unknown', others: 0, examples: [], note: 'AIF cannot tell on this system whether other programs share its account. Give AIF an account of its own' };
  if (uid === 0) return { state: 'administrator', others: 0, examples: [], note: 'AIF runs as the administrator: a mistake in AIF or in a connector then reaches the whole computer. Give AIF an account of its own' };
  const ps = new Map<number, { ppid: number; uid: number; name: string }>();
  for (const x of (o.list ?? (() => fs.readdirSync('/proc')))()) if (/^\d+$/.test(x)) try { const s = read(`/proc/${x}/status`); if (/^Z/.test(field(s, 'State'))) continue; ps.set(Number(x), { ppid: Number(field(s, 'PPid')), uid: Number(field(s, 'Uid').split(/\s+/)[1]), name: field(s, 'Name') }); } catch { /* ended meanwhile */ }
  // AIF's own family: everything it started, and the chain of programs that started it
  const mine = new Set<number>(); for (let p = me; p > 0 && !mine.has(p); p = ps.get(p)?.ppid ?? 0) mine.add(p); const parents = new Set(mine);
  for (let grew = true; grew;) { grew = false; for (const [p, x] of ps) if (!mine.has(p) && (x.ppid === me || (mine.has(x.ppid) && !parents.has(x.ppid)))) { mine.add(p); grew = true; } }
  const other = [...ps].filter(([p, x]) => x.uid === uid && !mine.has(p)).map(([, x]) => x.name);
  let login: boolean | undefined; try { const l = read('/etc/passwd').split('\n').map((r) => r.split(':')).find((r) => Number(r[2]) === uid && r.length >= 7); login = l ? !/(nologin|false)$/.test(l[6]) : undefined; } catch { /* unknown */ }
  const shared = other.length > 0 || login !== false; const examples = [...new Set(other)].slice(0, 5);
  return { state: shared ? 'shared' : 'own', others: other.length, examples, loginPossible: login, note: shared ? `${other.length ? `${other.length} other program(s) (${examples.join(', ')}) run under AIF's account` : 'people can sign in to AIF\'s account'}: such a program can read AIF's keys and provider passwords and go around AIF. Give AIF an account of its own (docs/platform/OWN_ACCOUNT.md)` : 'AIF has an account of its own' };
}
/** AIF_REQUIRE_OWN_ACCOUNT=1 */
export function requireOwnAccount(env: NodeJS.ProcessEnv, look: () => AccountPosture = accountPosture): AccountPosture {
  const p = look(); if (env.AIF_REQUIRE_OWN_ACCOUNT === '1' && p.state !== 'own') throw new AifError('ACCOUNT_SHARED', `AIF_REQUIRE_OWN_ACCOUNT is set, but ${p.note}`);
  if (env.AIF_REQUIRE_OWN_ACCOUNT !== undefined && !['0', '1', ''].includes(env.AIF_REQUIRE_OWN_ACCOUNT)) throw new AifError('CONFIG', 'AIF_REQUIRE_OWN_ACCOUNT must be 0 or 1'); return p;
}

/**
 * Connector host: the closed room. Linux only. The connector's process gets
 *  - its own file system view: Node, the system libraries and its own folder, all read-only. AIF's files are not there at all;
 *  - no network (an empty network namespace), and it sees no other process;
 *  - an end: a small trusted shell is the first process of the room. It dies with AIF, and Linux then ends everything in the room;
 *  - no privileges, and no way to get any (no capabilities, no-new-privileges);
 *  - when AIF runs as root: an account of its own ('account'). Otherwise the same account number without a way to use it ('namespace').
 * Level 'process' (Windows, Mac, or a Linux that forbids namespaces): only a separate process under Node's permission model. That is no
 * protection against hostile code, so src/connectors/host.ts uses it for AIF's own http connector only, never for a module.
 */
import { spawnSync } from 'node:child_process';
import { randomInt } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export type Level = 'account' | 'namespace' | 'process';
/** Account numbers that ordinary systems leave unused (between systemd's reserved ranges). */
const FIRST_UID = 60_600, UIDS = 577;
const given = new Set<number>();
/** An account number nobody uses: not a named account, no running process, not given out by this AIF. The random start keeps two AIFs on one computer apart. */
export function freeUid(): number {
  let named = ''; try { named = fs.readFileSync('/etc/passwd', 'utf8'); } catch { /* not Linux */ }
  const busy = new Set<number>(); try { for (const p of fs.readdirSync('/proc')) if (/^\d+$/.test(p)) try { busy.add(fs.statSync(`/proc/${p}`).uid); } catch { /* ended meanwhile */ } } catch { /* not Linux */ }
  const start = randomInt(UIDS); for (let i = 0; i < UIDS; i++) { const u = FIRST_UID + ((start + i) % UIDS); if (!given.has(u) && !busy.has(u) && !new RegExp(`^[^:]*:[^:]*:${u}:`, 'm').test(named)) { given.add(u); return u; } }
  throw new Error('no unused account number is left for a connector');
}
const RUNNER = path.join(import.meta.dirname, 'runner.ts');
const ROOM = `set -eu
R=$1 NODE=$2 RUNNER=$3 MODULE=$4 ENTRY=$5 ACCOUNT=$6 HIDDEN=$7
P=nosuid,nodev
mount -t tmpfs -o size=1m,mode=755,$P tmpfs "$R"
mkdir "$R/usr" "$R/proc" "$R/dev" "$R/app" "$R/connector" "$R/old"
mount --bind -o ro /usr "$R/usr"
for d in bin sbin lib lib64; do if [ -L "/$d" ]; then cp -P "/$d" "$R/$d"; elif [ -d "/$d" ]; then mkdir "$R/$d"; mount --bind -o ro "/$d" "$R/$d"; fi; done
for f in null urandom; do : > "$R/dev/$f"; mount --bind "/dev/$f" "$R/dev/$f"; done
: > "$R/app/node"; mount --bind -o ro "$NODE" "$R/app/node"
: > "$R/app/runner.ts"; mount --bind -o ro "$RUNNER" "$R/app/runner.ts"
KIND=http
if [ -n "$MODULE" ]; then mount --bind -o ro "$MODULE" "$R/connector"; KIND=module; fi
mount -t proc -o $P,noexec proc "$R/proc"
mount -o remount,bind,ro,$P "$R"
cd "$R"; pivot_root . old; cd /; umount -l /old
printf '%s\\n' "$HIDDEN" | while IFS= read -r f; do if [ -n "$f" ] && [ -e "$f" ]; then echo "still visible: $f" >&2; exit 97; fi; done
A= L=
if [ -n "$ACCOUNT" ]; then L="prlimit --nproc=64:64"; A="--reuid=$ACCOUNT --regid=$ACCOUNT --clear-groups"; fi
$L setpriv $A --bounding-set=-all --inh-caps=-all --no-new-privs /app/node --no-warnings --max-old-space-size=128 --permission --allow-fs-read=/app/runner.ts --allow-fs-read=/proc/self/status '--allow-fs-read=/connector/*' /app/runner.ts "$KIND" "/connector/$ENTRY"
exit $?`;

export interface Launch { command: string; args: string[]; env: Record<string, string>; level: Level; uid?: number; cleanup: () => void }
let known: Level | undefined;
/** What this computer can do, found out by trying once. */
export function availableLevel(): Level {
  if (known) return known;
  if (process.platform !== 'linux') return (known = 'process');
  const root = process.getuid?.() === 0; const l = room({ level: root ? 'account' : 'namespace', uid: freeUid(), hidden: [], probe: true });
  const r = spawnSync(l.command, l.args, { env: l.env, timeout: 15_000, encoding: 'utf8', input: '' }); l.cleanup();
  return (known = r.status === 0 && r.stdout.includes('"t":"ready"') ? l.level : 'process');
}
export function room(o: { level: Level; uid: number; module?: string; hidden: string[]; probe?: boolean }): Launch {
  if (o.level === 'process') {
    if (o.module) throw new Error('a module connector needs a closed room, which this computer does not offer');
    return { command: process.execPath, args: ['--no-warnings', '--max-old-space-size=128', '--permission', `--allow-fs-read=${RUNNER}`, RUNNER, 'http', '-'], env: process.platform === 'win32' ? { SYSTEMROOT: process.env.SYSTEMROOT ?? '' } : {}, level: 'process', cleanup: () => {} };
  }
  const account = o.level === 'account'; const mnt = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-room-'));
  const args = ['--pdeathsig', 'KILL', 'unshare', ...(account ? [] : ['--user', '--map-root-user']), '--mount', '--pid', '--fork', '--net', '--ipc', '--uts', '--kill-child=KILL', 'sh', '-c', ROOM, 'aif-room',
    mnt, fs.realpathSync(process.execPath), RUNNER, o.module ? path.dirname(o.module) : '', o.module ? path.basename(o.module) : '-', account ? String(o.uid) : '', o.hidden.join('\n')];
  return { command: 'setpriv', args, env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin' }, level: o.level, uid: account ? o.uid : undefined, cleanup: () => { try { fs.rmdirSync(mnt); } catch { /* still in use, or already gone */ } } };
}
/** Judges what the runner reported before foreign code was loaded. An empty answer means the room is as it should be. */
export function roomProblem(f: any, l: Launch): string | null {
  if (l.level === 'process') return null;
  if (!f || !Array.isArray(f.interfaces) || f.interfaces.some((x: string) => x !== 'lo')) return 'it can see a network';
  if (!/^0+$/.test(f.CapEff ?? '') || !/^0+$/.test(f.CapBnd ?? '') || f.NoNewPrivs !== '1') return 'it has privileges';
  return l.uid !== undefined && !new RegExp(`^${l.uid}\\s`).test(f.Uid ?? '') ? 'it does not run under its own account' : null;
}

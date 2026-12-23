/**
 * The place AIF's own programs run in: an account of its own without any privilege, a view of the file system that holds only what is needed, and a program file
 * that this account may run but not read. Because of the last point Linux treats the process as undumpable: no other process of the SAME account can read its
 * memory, its variables or its open files, or attach to it. Because `home` belongs to root, that account cannot reach AIF's files from outside this view either.
 */
import fs from 'node:fs';
import path from 'node:path';
import { BoundaryError } from './config.ts';
import type { Identity } from './config.ts';

/** Same process from beginning to end (exec), so the process the keeper started IS the engine, and it dies with the keeper. */
const VAULT = `set -eu
R=$1 NODE=$2 CODE=$3 UID_=$4 GID_=$5 RO=$6 RW=$7; shift 7
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
P=nosuid,nodev
mount -t tmpfs -o size=4m,mode=755,$P tmpfs "$R"
for d in usr proc dev etc tmp old; do mkdir "$R/$d"; done
mount --bind -o ro /usr "$R/usr"
for d in bin sbin lib lib64; do if [ -L "/$d" ]; then cp -P "/$d" "$R/$d"; elif [ -d "/$d" ]; then mkdir "$R/$d"; mount --bind -o ro "/$d" "$R/$d"; fi; done
for f in null zero full random urandom; do : > "$R/dev/$f"; mount --bind "/dev/$f" "$R/dev/$f"; done
ln -s /proc/self/fd "$R/dev/fd"
for f in passwd group resolv.conf hosts nsswitch.conf localtime host.conf gai.conf; do if [ -f "/etc/$f" ]; then : > "$R/etc/$f"; mount --bind -o ro "/etc/$f" "$R/etc/$f"; fi; done
for d in ssl ca-certificates alternatives pki; do if [ -d "/etc/$d" ]; then mkdir "$R/etc/$d"; mount --bind -o ro "/etc/$d" "$R/etc/$d"; fi; done
[ ! -d "$R/etc/ssl/private" ] || mount -t tmpfs -o size=4k,mode=000 tmpfs "$R/etc/ssl/private"
mount -t tmpfs -o "size=512m,mode=1777,$P" tmpfs "$R/tmp"
at() { if [ -d "$1" ]; then mkdir -p "$R$1"; else mkdir -p "$R\${1%/*}"; [ -e "$R$1" ] || : > "$R$1"; fi; mount --bind "$1" "$R$1"; mount -o "remount,bind,$2,$P" "$R$1"; }
at "$CODE" ro; at "$NODE" ro
printf '%s\\n' "$RO" | while IFS= read -r p; do [ -z "$p" ] || at "$p" ro; done
printf '%s\\n' "$RW" | while IFS= read -r p; do [ -z "$p" ] || at "$p" rw; done
mount -t proc -o $P,noexec proc "$R/proc"
mount -o remount,bind,ro,$P "$R"
cd "$R"; pivot_root . old; cd /; umount -l /old
ulimit -c 0; umask 077
exec setpriv --reuid="$UID_" --regid="$GID_" --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs setpriv --pdeathsig KILL "$NODE" --no-warnings "$@"`;

export interface VaultSpec { id: Identity; node: string; code: string; readOnly?: string[]; writable: string[]; mountpoint: string; ownProcesses?: boolean; command: string[] }
export function vault(s: VaultSpec): { command: string; args: string[] } {
  for (const p of [s.node, s.code, s.mountpoint, ...(s.readOnly ?? []), ...s.writable]) if (/[\n\0]/.test(p) || !path.isAbsolute(p)) throw new BoundaryError(`not usable as a place: ${p}`);
  const own = s.ownProcesses === true;   // then this process only waits for the first one inside, and takes it along when it ends
  return { command: own ? '/usr/bin/setpriv' : '/usr/bin/unshare', args: [...(own ? ['--pdeathsig', 'KILL', '/usr/bin/unshare'] : []), '--mount', '--propagation', 'private', '--ipc', '--uts', ...(own ? ['--pid', '--fork', '--kill-child=KILL'] : []), '/bin/sh', '-c', VAULT, 'aif-vault', s.mountpoint, s.node, s.code, String(s.id.uid), String(s.id.gid), (s.readOnly ?? []).join('\n'), s.writable.join('\n'), ...s.command] };
}
/** A copy of Node that everybody may run and only root may read. Made once for each version of Node. */
export function unreadableNode(bin: string, from = fs.realpathSync(process.execPath)): string {
  const st = fs.statSync(from), at = path.join(bin, `node-${st.size}-${Math.floor(st.mtimeMs)}-${st.ino}`); const good = () => { try { const x = fs.lstatSync(at); return x.isFile() && x.uid === 0 && (x.mode & 0o777) === 0o711 && x.size === st.size; } catch { return false; } };
  if (!good()) { const tmp = `${at}.${process.pid}`; fs.copyFileSync(from, tmp, fs.constants.COPYFILE_FICLONE); fs.chownSync(tmp, 0, 0); fs.chmodSync(tmp, 0o711); fs.renameSync(tmp, at); } if (!good()) throw new BoundaryError(`${at} could not be prepared`); return at;
}

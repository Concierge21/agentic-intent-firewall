/**
 * Agent room: the closed place an agent runs in. Linux only; there is no weaker variant. The agent gets
 *  - system programs, the listed programs (all read-only), its workspace, and an empty home and /tmp that vanish at the end;
 *  - a filter that removes system calls no agent needs (seccomp.ts);
 *  - no network but its own loopback. Its ways out are two sockets of the launcher: AIF's tools, and the filter for listed hosts;
 *  - an account that is not AIF's (AIF as root: the workspace's owner; otherwise a separate user namespace), no privileges, no view of other processes.
 * The first process is a small trusted shell that dies with the launcher; Linux then ends everything in the room.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { AgentRoomError } from './config.ts';
import { APPLY_FILTER, PRCTL, syscallFilter } from './seccomp.ts';

const HERE = import.meta.dirname;
const ROOM = `set -eu
R=$1 NODE=$2 HERE=$3 LINK=$4 WORK=$5 PROGRAMS=$6 HIDDEN=$7 ACCOUNT=$8 GROUP=$9; shift 9; AGENT_PATH=$1; PRCTL=$2; FILTER=$3; APPLY=$4; shift 4
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
P=nosuid,nodev; O=\${ACCOUNT:-0}
mount -t tmpfs -o size=4m,mode=755,$P tmpfs "$R"
for d in usr proc dev dev/shm aif aif/link etc etc/ssl etc/ssl/certs home home/agent tmp old; do mkdir "$R/$d"; done
mount --bind -o ro /usr "$R/usr"
for d in bin sbin lib lib64; do if [ -L "/$d" ]; then cp -P "/$d" "$R/$d"; elif [ -d "/$d" ]; then mkdir "$R/$d"; mount --bind -o ro "/$d" "$R/$d"; fi; done
for f in null zero full random urandom; do : > "$R/dev/$f"; mount --bind "/dev/$f" "$R/dev/$f"; done
ln -s /proc/self/fd "$R/dev/fd"; ln -s /proc/self/fd/0 "$R/dev/stdin"; ln -s /proc/self/fd/1 "$R/dev/stdout"; ln -s /proc/self/fd/2 "$R/dev/stderr"
for f in node entry.mjs mcp.mjs; do : > "$R/aif/$f"; done
mount --bind -o ro "$NODE" "$R/aif/node"; mount --bind -o ro "$HERE/entry.mjs" "$R/aif/entry.mjs"; mount --bind -o ro "$HERE/mcp.mjs" "$R/aif/mcp.mjs"
mount --bind "$LINK" "$R/aif/link"
printf '{"mcpServers":{"aif":{"command":"/aif/node","args":["/aif/mcp.mjs"]}}}\\n' > "$R/aif/mcp.json"
printf 'root:x:0:0::/:/bin/false\\nagent:x:%s:%s::/home/agent:/bin/sh\\n' "\${ACCOUNT:-1000}" "\${GROUP:-1000}" > "$R/etc/passwd"; printf 'root:x:0:\\nagent:x:%s:\\n' "\${GROUP:-1000}" > "$R/etc/group"
printf '127.0.0.1 localhost\\n' > "$R/etc/hosts"; printf 'hosts: files\\n' > "$R/etc/nsswitch.conf"
if [ -f "$LINK/ca.pem" ]; then cat "$LINK/ca.pem" > "$R/etc/ssl/certs/ca-certificates.crt"; cat "$LINK/ca.pem" > "$R/aif/ca.pem"; fi
if [ -d /etc/alternatives ]; then mkdir "$R/etc/alternatives"; mount --bind -o ro /etc/alternatives "$R/etc/alternatives"; fi
mount -t tmpfs -o "size=512m,mode=700,uid=$O,$P" tmpfs "$R/home/agent"; mount -t tmpfs -o "size=512m,mode=1777,$P" tmpfs "$R/tmp"; mount -t tmpfs -o "size=128m,mode=1777,$P" tmpfs "$R/dev/shm"
printf '%s\\n' "$PROGRAMS" | while IFS= read -r p; do
  if [ -d "$p" ]; then mkdir -p "$R$p"; mount --bind -o ro "$p" "$R$p"; elif [ -n "$p" ]; then mkdir -p "$R\${p%/*}"; [ -e "$R$p" ] || : > "$R$p"; mount --bind -o ro "$p" "$R$p"; fi; done
mkdir -p "$R$WORK"; mount --bind "$WORK" "$R$WORK"
mount -t proc -o $P,noexec proc "$R/proc"
mount -o remount,bind,ro,$P "$R"
perl -e 'socket(S,2,2,0) or die; $r=pack("a16 s x14","lo",0x49); ioctl(S,0x8914,$r) or die "loopback: $!"' || { echo "the room's loopback could not be started (perl is needed)" >&2; exit 96; }
cd "$R"; pivot_root . old; cd /; umount -l /old
printf '%s\\n' "$HIDDEN" | while IFS= read -r f; do if [ -n "$f" ] && [ -e "$f" ]; then echo "still visible: $f" >&2; exit 97; fi; done
cd "$WORK"; export PATH="$AGENT_PATH"
if [ -n "$ACCOUNT" ]; then /usr/bin/prlimit --nproc=1024:1024 --core=0 /usr/bin/setpriv --reuid="$ACCOUNT" --regid="$GROUP" --clear-groups --bounding-set=-all --inh-caps=-all --no-new-privs /usr/bin/perl -e "$APPLY" "$PRCTL" "$FILTER" /aif/node --no-warnings /aif/entry.mjs "$@"
else /usr/bin/unshare --user --map-user=1000 --map-group=1000 /usr/bin/setpriv --no-new-privs /usr/bin/perl -e "$APPLY" "$PRCTL" "$FILTER" /aif/node --no-warnings /aif/entry.mjs "$@"; fi
exit $?`;

export interface RoomSpec { link: string; workspace: string; programs: string[]; hidden: string[]; account?: { uid: number; gid: number }; env: Record<string, string>; command: string[] }
export function agentRoom(s: RoomSpec): { command: string; args: string[]; env: Record<string, string>; cleanup: () => void } {
  const filter = syscallFilter(); if (!filter) throw new AgentRoomError(`an agent room is not possible on this processor (${process.arch}): the filter for system calls is missing`);
  const mnt = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-agent-room-')); const { PATH: agentPath, ...env } = s.env;
  return { command: '/usr/bin/setpriv', env: { ...env, PATH: '/usr/sbin:/usr/bin:/sbin:/bin' }, cleanup: () => { try { fs.rmdirSync(mnt); } catch { /* already gone */ } },
    args: ['--pdeathsig', 'KILL', '/usr/bin/unshare', ...(s.account ? [] : ['--user', '--map-root-user']), '--mount', '--pid', '--fork', '--net', '--ipc', '--uts', '--kill-child=KILL', '/bin/sh', '-c', ROOM, 'aif-agent-room',
      mnt, fs.realpathSync(process.execPath), HERE, s.link, s.workspace, s.programs.join('\n'), s.hidden.join('\n'), s.account ? String(s.account.uid) : '', s.account ? String(s.account.gid) : '', agentPath ?? '/usr/local/bin:/usr/bin:/bin', PRCTL[process.arch], filter, APPLY_FILTER, ...s.command] };
}

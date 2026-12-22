/**
 * Operating-system differences that matter for secret files (host runtime v1).
 *
 * POSIX: a secret file or directory must not be open to group/others; the mode bits are the evidence. Unchanged.
 * Windows: Node reports synthetic mode bits (0666/0444) that say nothing about who can read a file, so the POSIX test would
 * refuse EVERY key file. There, access is controlled by ACLs: the host runtime restricts its home directory with icacls on
 * every start (restrictToOwner) and refuses to start when that fails. Somebody who runs AIF on Windows without the host
 * runtime must restrict the key directory themselves.
 */
import { spawnSync } from 'node:child_process';
import os from 'node:os';

export const modeTooOpen = (mode: number, mask: number, platform: string = process.platform): boolean => platform !== 'win32' && (mode & mask) !== 0;

/** Windows only: owner-only ACL (inherited by everything inside). Returns a problem description, or null. No-op elsewhere. */
export function restrictToOwner(dir: string, platform: string = process.platform, run: (cmd: string, args: string[]) => { status: number | null } = (c, a) => spawnSync(c, a, { windowsHide: true, stdio: 'ignore' })): string | null {
  if (platform !== 'win32') return null;
  const u = os.userInfo().username; const who = process.env.USERDOMAIN ? `${process.env.USERDOMAIN}\\${u}` : u;
  const r = run('icacls', [dir, '/inheritance:r', '/grant:r', `${who}:(OI)(CI)F`, '/grant:r', '*S-1-5-18:(OI)(CI)F', '/Q']);
  return r.status === 0 ? null : `could not restrict ${dir} to the current Windows account (icacls failed)`;
}

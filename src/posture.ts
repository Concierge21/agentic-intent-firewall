/**
 * Where does an agent call from? (finding AUD-2) An agent that runs under AIF's own account, or as administrator, can read AIF's keys and
 * the provider passwords and go around AIF. For a connection from this computer Linux says which account owns the other end.
 * This finds a wrong setup. It is no proof against an attacker: whoever already runs under AIF's account can pretend to be somewhere else.
 */
import fs from 'node:fs';
import net from 'node:net';
import type { Socket } from 'node:net';

export type Place = 'room' | 'other-account' | 'elsewhere' | 'same-account' | 'unknown' | 'room-ended';
const plain = (a: string | undefined) => (a ?? '').replace(/^::ffff:/, '');
const v4hex = (a: string) => a.split('.').reverse().map((x) => Number(x).toString(16).padStart(2, '0')).join('').toUpperCase();
const port = (n: number) => n.toString(16).padStart(4, '0').toUpperCase();
/** Account number of the process on this computer that holds the other end; undefined when the table does not show it. */
export function peerUid(remote: { address: string; port: number }, local: { address: string; port: number }, read: (f: string) => string = (f) => fs.readFileSync(f, 'utf8')): number | undefined {
  const four = net.isIPv4(remote.address);
  for (const f of ['/proc/net/tcp', '/proc/net/tcp6']) {
    let t: string; try { t = read(f); } catch { continue; }
    for (const l of t.split('\n').slice(1)) {
      const c = l.trim().split(/\s+/); if (c.length < 8) continue; const [a, p] = c[1].split(':'), [ra, rp] = c[2].split(':');
      if (p !== port(remote.port) || rp !== port(local.port)) continue;
      if (four ? a.endsWith(v4hex(remote.address)) && ra.endsWith(v4hex(local.address)) : a.length === 32) return Number(c[7]);
    }
  }
  return undefined;
}
const seen = new WeakMap<Socket, Place>();
/**
 * `via`: address of the real client when a trusted proxy reported one. A proxy on this computer is believed only when it runs under AIF's account or the
 * administrator's: otherwise any local program could write a listed address into the header itself.
 */
export function placeOf(s: Socket, via?: string): Place {
  const remote = plain(s.remoteAddress), local = plain(s.localAddress); let p = seen.get(s);
  if (!p) {
    p = 'elsewhere';
    if (/^127\./.test(remote) || remote === '::1' || (remote !== '' && remote === local)) {
      const uid = process.platform === 'linux' ? peerUid({ address: remote, port: s.remotePort! }, { address: local, port: s.localPort! }) : undefined;
      p = uid === undefined ? 'unknown' : uid === 0 || uid === process.getuid!() ? 'same-account' : 'other-account';
    }
    seen.set(s, p);
  }
  return via && via !== remote && !/^(127\.|::1$)/.test(via) && (p === 'elsewhere' || p === 'same-account') ? 'elsewhere' : p;
}

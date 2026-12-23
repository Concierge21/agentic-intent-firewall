/**
 * Protected destinations: addresses only AIF's engine may open a connection to. For services that would answer without a password, or to be sure that a copied
 * password is of no use on this computer. A rule of the Linux firewall, by account. It stays in force when AIF stops: then nobody reaches them.
 */
import { spawnSync } from 'node:child_process';
import { BoundaryError } from './config.ts';
const TABLE = 'aif_boundary'; const nft = (input: string) => spawnSync('nft', [input], { encoding: 'utf8', timeout: 15_000, env: { PATH: '/usr/sbin:/usr/bin:/sbin:/bin' } });
export function rules(uid: number, l: Array<{ address: string; port: number }>): string {
  return [`table inet ${TABLE} {}`, `delete table inet ${TABLE}`, `table inet ${TABLE} {`, ' chain output {', '  type filter hook output priority 0; policy accept;', ...l.map((d) => `  ${d.address.includes(':') ? 'ip6' : 'ip'} daddr ${d.address} meta l4proto { tcp, udp } th dport ${d.port} meta skuid != ${uid} reject`), ' }', '}', ''].join('\n');
}
export function protectDestinations(uid: number, l: Array<{ address: string; port: number }>): void { if (!l.length) return; const r = nft(rules(uid, l)); if (r.status !== 0) throw new BoundaryError(`protectedDestinations need nftables: ${(r.stderr || r.error?.message || '').trim().slice(0, 200)}`); }
export function unprotectDestinations(): void { nft(`table inet ${TABLE} {}\ndelete table inet ${TABLE}\n`); }

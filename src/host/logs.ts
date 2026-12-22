/**
 * Host records.
 *  recovery log   plain sentences for the owner (recovery.log + in memory for the screen)
 *  journal        the same events plus every remote-access decision, append-only and hash-chained (OpsJournal). It shows
 *                 accidental or partial changes; somebody who controls this computer controls its key too.
 *  access log     one line per remote request: time, method, path, status, address, device. Never query strings, headers, bodies, tokens.
 */
import fs from 'node:fs';
import { randomBytes } from 'node:crypto';
import { OpsJournal } from '../ops/journal.ts';
import type { Paths } from './config.ts';
import { writePrivate } from './config.ts';

export type Level = 'info' | 'warn' | 'error';
export interface RecoveryLine { at: number; level: Level; text: string }
const MAX = 5 * 1024 * 1024;
function appendLine(file: string, line: string): void {
  try { if (fs.existsSync(file) && fs.statSync(file).size > MAX) fs.renameSync(file, file + '.1'); } catch { /* keep writing to the current file */ }
  fs.appendFileSync(file, line + '\n', { mode: 0o600 });
}
export class HostLogs {
  readonly journal: OpsJournal; readonly secret: string; private p: Paths; private recent: RecoveryLine[] = []; private echo: boolean;
  constructor(p: Paths, echo = true) {
    this.p = p; this.echo = echo; const kf = p.at('journal.key');
    if (!fs.existsSync(kf)) writePrivate(kf, randomBytes(32).toString('hex'));
    this.secret = fs.readFileSync(kf, 'utf8').trim(); this.journal = new OpsJournal(p.at('journal.db'), this.secret);
    this.recent = this.journal.list('recovery').slice(-60).map((e) => ({ at: e.ts, level: e.body.level, text: e.body.text }));
  }
  note(level: Level, text: string): void {
    const at = Date.now(); this.recent.push({ at, level, text }); if (this.recent.length > 200) this.recent.shift();
    this.journal.append(at, 'host-manager', 'recovery', { level, text });
    appendLine(this.p.at('recovery.log'), `${new Date(at).toISOString()} ${level.toUpperCase().padEnd(5)} ${text}`);
    if (this.echo) process.stdout.write(`  ${level === 'info' ? '·' : level === 'warn' ? '!' : 'x'} ${text}\n`);
  }
  security(kind: string, body: Record<string, unknown>): void { this.journal.append(Date.now(), 'host-gate', 'security.' + kind, body); }
  access(e: { method: string; path: string; status: number; ip: string; device?: string; ms: number }): void {
    appendLine(this.p.at('access.log'), JSON.stringify({ t: new Date().toISOString(), ...e, path: e.path.slice(0, 200) }));
  }
  recovery(n = 40): RecoveryLine[] { return this.recent.slice(-n).reverse(); }
  close(): void { this.journal.close(); }
}

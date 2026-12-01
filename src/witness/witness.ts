/**
 * Session 3 (criterion 15): an external checkpoint WITNESS, a separate service with its own Ed25519 signing key, its own
 * append-only hash-chained log and its own sequence authority. AIF submits signed audit checkpoints; the witness checks
 * per-organization monotonicity (a lower or equal sequence with a different hash is a rollback or a fork and is REFUSED and
 * recorded), records the checkpoint, and returns a receipt signed with its private key. Verifiers need only the PUBLIC key.
 *
 * TRUST BOUNDARY (stated with every claim): the guarantee is independent only if the witness runs under a different
 * administrative authority than AIF's database, audit and keys (another host/account/organization, its log on storage AIF's
 * administrators cannot write). In this repository it is exercised as a separate PROCESS with a separate directory and key
 * on the SAME host: that demonstrates the protocol and its detection properties, NOT an independent trust boundary.
 */
import { createHash, generateKeyPairSync, createPrivateKey, createPublicKey, sign as edSign, verify as edVerify } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync, writeFileSync, chmodSync } from 'node:fs';
import { join } from 'node:path';
import { canonical } from '../crypto.ts';

export interface CheckpointSubject { orgId: string; seq: number; hash: string; at: number; sig: string }
export interface WitnessEntry { wseq: number; at: number; prev: string; kind: 'checkpoint' | 'refused'; subject: CheckpointSubject; reason?: string; h: string }
export interface Receipt { witness: string; wseq: number; at: number; orgId: string; seq: number; hash: string; logHead: string; sig: string }

const sha = (s: string) => createHash('sha256').update(s).digest('hex');
const receiptBody = (r: Omit<Receipt, 'sig'>) => 'aif-witness-receipt|v1|' + canonical(r);
export const witnessId = (publicKeyPem: string) => 'w-' + sha(publicKeyPem).slice(0, 16);

export function verifyReceipt(r: Receipt, publicKeyPem: string): boolean {
  if (!r || typeof r.sig !== 'string' || r.witness !== witnessId(publicKeyPem)) return false;
  const { sig, ...body } = r;
  try { return edVerify(null, Buffer.from(receiptBody(body)), createPublicKey(publicKeyPem), Buffer.from(sig, 'base64url')); } catch { return false; }
}
/** Verifies a witness log export: hash chain, contiguous wseq from 0, and (optionally) that it still contains every receipt held. */
export function verifyWitnessLog(entries: WitnessEntry[], held: Receipt[] = []): string[] {
  const problems: string[] = []; let prev = 'GENESIS';
  entries.forEach((e, i) => {
    const { h, ...body } = e;
    if (e.wseq !== i) problems.push(`WITNESS_LOG_GAP at ${i} (entry says ${e.wseq})`);
    if (e.prev !== prev) problems.push(`WITNESS_LOG_BROKEN_LINK at ${e.wseq}`);
    if (sha(canonical(body)) !== h) problems.push(`WITNESS_LOG_ALTERED at ${e.wseq}`);
    prev = h;
  });
  for (const r of held) {
    const e = entries[r.wseq];
    if (!e) problems.push(`WITNESS_LOG_ROLLED_BACK: receipt ${r.wseq} is beyond the witness log (length ${entries.length})`);
    else if (e.subject.hash !== r.hash || e.subject.seq !== r.seq || e.subject.orgId !== r.orgId || e.h !== r.logHead) problems.push(`WITNESS_LOG_REWRITTEN: entry ${r.wseq} differs from the receipt`);
  }
  return problems;
}

export class Witness {
  private dir: string; private priv: ReturnType<typeof createPrivateKey>; readonly publicKeyPem: string; readonly id: string;
  private entries: WitnessEntry[] = [];
  constructor(dir: string) {
    this.dir = dir; mkdirSync(dir, { recursive: true, mode: 0o700 });
    const kp = join(dir, 'witness-key.pem');
    if (!existsSync(kp)) { const { privateKey } = generateKeyPairSync('ed25519'); writeFileSync(kp, privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 }); }
    chmodSync(kp, 0o600);
    this.priv = createPrivateKey(readFileSync(kp)); this.publicKeyPem = createPublicKey(this.priv).export({ type: 'spki', format: 'pem' }).toString();
    this.id = witnessId(this.publicKeyPem);
    const lp = join(dir, 'witness.log');
    if (existsSync(lp)) this.entries = readFileSync(lp, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l));
    const p = verifyWitnessLog(this.entries);
    if (p.length) throw new Error('WITNESS_LOG_INVALID: ' + p.join('; '));   // the witness refuses to serve from a damaged log
  }
  private append(kind: WitnessEntry['kind'], subject: CheckpointSubject, now: number, reason?: string): WitnessEntry {
    const body = { wseq: this.entries.length, at: now, prev: this.entries.length ? this.entries[this.entries.length - 1].h : 'GENESIS', kind, subject, reason };
    const e: WitnessEntry = { ...body, h: sha(canonical(body)) } as WitnessEntry;
    appendFileSync(join(this.dir, 'witness.log'), JSON.stringify(e) + '\n', { mode: 0o600 }); this.entries.push(e); return e;
  }
  private receipt(e: WitnessEntry): Receipt {
    const body = { witness: this.id, wseq: e.wseq, at: e.at, orgId: e.subject.orgId, seq: e.subject.seq, hash: e.subject.hash, logHead: e.h };
    return { ...body, sig: edSign(null, Buffer.from(receiptBody(body)), this.priv).toString('base64url') };
  }
  /** Records a checkpoint. Idempotent for an identical resubmission (replay returns the original receipt, adds nothing). */
  submit(cp: CheckpointSubject, now = Date.now()): { ok: true; receipt: Receipt; replay: boolean } | { ok: false; code: string; detail: string } {
    if (!cp || typeof cp.orgId !== 'string' || !Number.isInteger(cp.seq) || cp.seq < 0 || !/^[0-9a-f]{64}$/.test(String(cp.hash)) || typeof cp.sig !== 'string')
      return { ok: false, code: 'INVALID', detail: 'not a checkpoint' };
    const same = this.entries.find((e) => e.kind === 'checkpoint' && e.subject.orgId === cp.orgId && e.subject.seq === cp.seq);
    if (same) {
      if (same.subject.hash === cp.hash) return { ok: true, receipt: this.receipt(same), replay: true };
      this.append('refused', cp, now, `FORK: seq ${cp.seq} was witnessed with a different hash`);
      return { ok: false, code: 'FORK', detail: `sequence ${cp.seq} of ${cp.orgId} was already witnessed with a different hash` };
    }
    const last = [...this.entries].reverse().find((e) => e.kind === 'checkpoint' && e.subject.orgId === cp.orgId);
    if (last && cp.seq < last.subject.seq) {
      this.append('refused', cp, now, `ROLLBACK: seq ${cp.seq} < witnessed ${last.subject.seq}`);
      return { ok: false, code: 'ROLLBACK', detail: `checkpoint sequence ${cp.seq} is below the last witnessed ${last.subject.seq}: the audit log was rolled back or truncated` };
    }
    return { ok: true, receipt: this.receipt(this.append('checkpoint', cp, now)), replay: false };
  }
  log(orgId?: string): WitnessEntry[] { return orgId ? this.entries.filter((e) => e.subject.orgId === orgId) : [...this.entries]; }
  fullLog(): WitnessEntry[] { return [...this.entries]; }
}

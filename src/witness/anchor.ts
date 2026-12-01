/**
 * Session 3 (criterion 15): AIF side of external anchoring. anchorToWitness() creates a signed checkpoint, submits it, verifies
 * the receipt with the PINNED witness public key and records the receipt in AIF's own audit ('audit.witnessed'), so each side
 * holds the other's evidence. verifyWithWitness() cross-checks: the witness log's own integrity, every AIF-held receipt against
 * that log (detects a witness rollback/rewrite), and every witnessed checkpoint against AIF's audit (detects truncation,
 * rollback and rewriting of AIF history EVEN BY SOMEONE HOLDING AIF's DATABASE AND KEYS, as long as they do not also control
 * the witness). Trust boundary: see src/witness/witness.ts.
 */
import type { Firewall } from '../gateway.ts';
import { verifyReceipt, verifyWitnessLog } from './witness.ts';
import type { CheckpointSubject, Receipt, WitnessEntry } from './witness.ts';

export type Submit = (cp: CheckpointSubject) => Promise<{ ok: true; receipt: Receipt } | { ok: false; code: string; detail?: string }>;

export async function anchorToWitness(fw: Firewall, userId: string, orgId: string, submit: Submit, witnessPem: string): Promise<{ ok: true; receipt: Receipt } | { ok: false; code: string; detail?: string }> {
  const cp = fw.auditCheckpoint(userId, orgId);
  let r: Awaited<ReturnType<Submit>>;
  try { r = await submit(cp); } catch (e) { fw.recordWitnessEvent(userId, orgId, { outcome: 'UNREACHABLE', seq: cp.seq, detail: String((e as Error).message).slice(0, 200) }); return { ok: false, code: 'WITNESS_UNREACHABLE', detail: (e as Error).message }; }
  if (!r.ok) { fw.recordWitnessEvent(userId, orgId, { outcome: 'REFUSED', seq: cp.seq, code: r.code }); return r; }
  if (!verifyReceipt(r.receipt, witnessPem) || r.receipt.hash !== cp.hash || r.receipt.seq !== cp.seq || r.receipt.orgId !== orgId) {
    fw.recordWitnessEvent(userId, orgId, { outcome: 'BAD_RECEIPT', seq: cp.seq }); return { ok: false, code: 'WITNESS_RECEIPT_INVALID' };
  }
  fw.recordWitnessEvent(userId, orgId, { outcome: 'WITNESSED', seq: cp.seq, receipt: r.receipt });
  return { ok: true, receipt: r.receipt };
}

export function verifyWithWitness(fw: Firewall, userId: string, orgId: string, witnessLog: WitnessEntry[], witnessPem: string): { ok: boolean; problems: string[]; witnessedUpTo: number; unanchoredEntries: number } {
  const problems: string[] = [];
  const held: Receipt[] = fw.witnessReceipts(userId, orgId);
  for (const r of held) if (!verifyReceipt(r, witnessPem)) problems.push(`RECEIPT_SIGNATURE_INVALID wseq ${r.wseq}`);
  problems.push(...verifyWitnessLog(witnessLog, held.filter((r) => verifyReceipt(r, witnessPem))));
  const chain = fw.audit.verify(orgId); if (!chain.ok) problems.push(`AIF_CHAIN_BROKEN at ${chain.brokenAt}: ${chain.reason}`);
  const head = fw.audit.head(orgId); const bySeq = new Map(fw.audit.query(orgId).map((e) => [e.seq, e.hash]));
  const mine = witnessLog.filter((e) => e.kind === 'checkpoint' && e.subject.orgId === orgId);
  for (const e of mine) {
    if (!head || head.seq < e.subject.seq) problems.push(`AIF_TRUNCATED_OR_ROLLED_BACK: the witness saw seq ${e.subject.seq}; AIF's log ends at ${head ? head.seq : 'nothing'}`);
    else if (bySeq.get(e.subject.seq) !== e.subject.hash) problems.push(`AIF_HISTORY_REWRITTEN: entry ${e.subject.seq} differs from what the witness recorded`);
  }
  const heldW = new Set(held.map((r) => r.wseq));
  for (const e of mine) if (!heldW.has(e.wseq)) problems.push(`AIF_MISSING_RECEIPT: witness entry ${e.wseq} (seq ${e.subject.seq}) has no receipt in AIF's audit (AIF audit truncated or the record was removed)`);
  for (const e of witnessLog.filter((x) => x.kind === 'refused' && x.subject.orgId === orgId)) problems.push(`WITNESS_REFUSED_SUBMISSION wseq ${e.wseq}: ${e.reason}`);
  const witnessedUpTo = mine.length ? Math.max(...mine.map((e) => e.subject.seq)) : -1;
  return { ok: problems.length === 0, problems, witnessedUpTo, unanchoredEntries: head ? head.seq - witnessedUpTo : 0 };
}

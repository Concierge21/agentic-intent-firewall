import { hashOf, hmacHex, safeEqual } from './crypto.ts';
import type { Keyring } from './keyring.ts';
import { maskText } from './dlp.ts';

export interface AuditEntry {
  seq: number; ts: number; orgId: string; type: string; correlationId: string;
  data: Record<string, unknown>; prevHash: string; hash: string; sig: string;
}
const SENSITIVE_KEY = /pass(word)?|secret|token|api[_-]?key|authorization|credential|private[_-]?key|cvv|ssn/i;
/** The name of a short-lived credential. It opens nothing, and without it the record could not say who acted. */
const PUBLIC_ID = /^crd_[0-9a-f]{24}$/;

/** Protect sensitive values before they ever reach the log. */
export function redact(v: unknown, depth = 0): unknown {
  if (depth > 6) return '[TRUNCATED]';
  if (typeof v === 'string') return maskText(v).slice(0, 500);
  if (Array.isArray(v)) return v.slice(0, 50).map((x) => redact(x, depth + 1));
  if (v && typeof v === 'object') {
    const o: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v)) o[k] = SENSITIVE_KEY.test(k) && !(k === 'credentialId' && typeof val === 'string' && PUBLIC_ID.test(val)) ? '[REDACTED]' : redact(val, depth + 1);
    return o;
  }
  return v;
}

/**
 * Per-organization hash chain. Each entry commits to its predecessor (prevHash) and carries an HMAC
 * over its hash, so recomputing the chain after tampering requires the audit key.
 * Storage here is in-memory; production needs an append-only store plus external anchoring of head().
 */
export class AuditLog {
  private chains = new Map<string, AuditEntry[]>();
  private key: Buffer | string;
  private kr?: Keyring;
  /** Session 3: with a keyring, entries are signed by the purpose-'audit' key (kid in the signature); without, the legacy format. */
  constructor(key: Buffer | string, keyring?: Keyring) { this.key = key; this.kr = keyring; }

  append(orgId: string, type: string, correlationId: string, data: Record<string, unknown>, now: number): AuditEntry {
    let chain = this.chains.get(orgId);
    if (!chain) { chain = []; this.chains.set(orgId, chain); }
    const body = {
      seq: chain.length, ts: now, orgId, type, correlationId,
      data: redact(data) as Record<string, unknown>,
      prevHash: chain.length ? chain[chain.length - 1].hash : 'GENESIS',
    };
    const hash = hashOf(body);
    const entry: AuditEntry = { ...body, hash, sig: this.kr ? this.kr.signAudit(hash) : hmacHex(this.key, hash) };
    chain.push(entry);
    return entry;
  }

  verify(orgId: string): { ok: boolean; checked: number; brokenAt?: number; reason?: string } {
    const chain = this.chains.get(orgId) ?? [];
    let prev = 'GENESIS';
    for (const e of chain) {
      const { hash, sig, ...body } = e;
      if (e.prevHash !== prev) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: 'broken hash link' };
      if (hashOf(body) !== hash) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: 'entry content altered' };
      if (this.kr) { const v = this.kr.verifyAudit(hash, sig, e.ts); if (!v.ok) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: v.reason }; }
      else if (!safeEqual(sig, hmacHex(this.key, hash))) return { ok: false, checked: e.seq, brokenAt: e.seq, reason: 'invalid signature' };
      prev = hash;
    }
    return { ok: true, checked: chain.length };
  }
  /** Signed chain head: anchor this externally to detect tail truncation. */
  head(orgId: string): { seq: number; hash: string; sig: string } | null {
    const c = this.chains.get(orgId);
    if (!c?.length) return null;
    const e = c[c.length - 1];
    return { seq: e.seq, hash: e.hash, sig: e.sig };
  }
  query(orgId: string, f: { type?: string; agentId?: string; tool?: string; decision?: string; from?: number; to?: number; correlationId?: string } = {}): AuditEntry[] {
    return (this.chains.get(orgId) ?? []).filter((e) =>
      (!f.type || e.type === f.type) && (!f.agentId || e.data.agentId === f.agentId) &&
      (!f.tool || e.data.tool === f.tool) && (!f.decision || e.data.decision === f.decision) &&
      (!f.correlationId || e.correlationId === f.correlationId) &&
      (f.from === undefined || e.ts >= f.from) && (f.to === undefined || e.ts <= f.to));
  }
  exportJsonl(orgId: string): string { return (this.chains.get(orgId) ?? []).map((e) => JSON.stringify(e)).join('\n'); }
  /** TEST ONLY: exposes the live array so tests can simulate a storage-level attacker. */
  _unsafeChain(orgId: string): AuditEntry[] { return this.chains.get(orgId) ?? []; }
}

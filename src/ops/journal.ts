/**
 * Platform v1: the operations journal. Append-only, hash-chained, in its OWN SQLite file (not the protected instance's
 * database). Each agent entry carries the agent's own Ed25519 signature over what it asked for, so an entry can be attributed
 * to an agent identity without trusting the broker; each entry is also chained and MACed by the broker.
 *
 * Trust boundary: whoever controls both this file and the broker's key can rewrite the chain (they cannot forge an agent's
 * signature). Anchor head() somewhere the operations host cannot write to; the witness (src/witness) is the intended place.
 */
import { DatabaseSync } from 'node:sqlite';
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign as edSign, verify as edVerify } from 'node:crypto';
import { canonical, hashOf, hmacHex, safeEqual } from '../crypto.ts';

export interface JournalEntry { seq: number; ts: number; actor: string; kind: string; body: any; agentSig: string | null; prev: string; hash: string; mac: string }
export interface Envelope { tool: string; args: Record<string, unknown>; requestId: string }

export const newIdentity = () => { const k = generateKeyPairSync('ed25519'); return { privatePem: k.privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), publicPem: k.publicKey.export({ type: 'spki', format: 'pem' }).toString() }; };
export const signEnvelope = (e: Envelope, privatePem: string): string => edSign(null, Buffer.from('aif-ops-envelope:' + canonical(e)), createPrivateKey(privatePem)).toString('base64url');
export function verifyEnvelope(e: Envelope, sig: unknown, publicPem: string): boolean {
  if (typeof sig !== 'string' || sig.length > 200) return false;
  try { return edVerify(null, Buffer.from('aif-ops-envelope:' + canonical(e)), createPublicKey(publicPem), Buffer.from(sig, 'base64url')); } catch { return false; }
}

export class OpsJournal {
  private db: DatabaseSync; private key: string;
  constructor(path: string, key: string) {
    this.key = key; this.db = new DatabaseSync(path);
    this.db.exec(`PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
      CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, agent_sig TEXT, prev TEXT NOT NULL, hash TEXT NOT NULL, mac TEXT NOT NULL) STRICT;
      CREATE TRIGGER IF NOT EXISTS journal_no_update BEFORE UPDATE ON journal BEGIN SELECT RAISE(ABORT, 'the operations journal is append-only'); END;
      CREATE TRIGGER IF NOT EXISTS journal_no_delete BEFORE DELETE ON journal BEGIN SELECT RAISE(ABORT, 'the operations journal is append-only'); END;`);
  }
  append(ts: number, actor: string, kind: string, body: unknown, agentSig: string | null = null): JournalEntry {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const last = this.db.prepare('SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1').get() as any;
      const seq = last ? Number(last.seq) + 1 : 0, prev = last ? String(last.hash) : 'GENESIS';
      const clean = JSON.parse(canonical(body));
      const hash = hashOf({ seq, ts, actor, kind, body: clean, agentSig, prev }), mac = hmacHex(this.key, 'aif-ops-journal:' + hash);
      this.db.prepare('INSERT INTO journal VALUES (?,?,?,?,?,?,?,?,?)').run(seq, ts, actor, kind, JSON.stringify(clean), agentSig, prev, hash, mac);
      this.db.exec('COMMIT');
      return { seq, ts, actor, kind, body: clean, agentSig, prev, hash, mac };
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }
  list(kind?: string): JournalEntry[] {
    const rows = (kind ? this.db.prepare('SELECT * FROM journal WHERE kind=? ORDER BY seq').all(kind) : this.db.prepare('SELECT * FROM journal ORDER BY seq').all()) as any[];
    return rows.map((r) => ({ seq: Number(r.seq), ts: Number(r.ts), actor: r.actor, kind: r.kind, body: JSON.parse(r.body), agentSig: r.agent_sig, prev: r.prev, hash: r.hash, mac: r.mac }));
  }
  verify(): { ok: boolean; checked: number; reason?: string } {
    let prev = 'GENESIS', n = 0;
    for (const e of this.list()) {
      const { hash, mac, ...body } = e;
      if (e.seq !== n || e.prev !== prev) return { ok: false, checked: n, reason: `broken link at ${e.seq}` };
      if (hashOf(body) !== hash) return { ok: false, checked: n, reason: `entry ${e.seq} altered` };
      if (!safeEqual(mac, hmacHex(this.key, 'aif-ops-journal:' + hash))) return { ok: false, checked: n, reason: `invalid MAC at ${e.seq}` };
      prev = hash; n++;
    }
    return { ok: true, checked: n };
  }
  head(): { seq: number; hash: string } | null { const r = this.db.prepare('SELECT seq, hash FROM journal ORDER BY seq DESC LIMIT 1').get() as any; return r ? { seq: Number(r.seq), hash: r.hash } : null; }
  close(): void { this.db.close(); }
}

import { MemoryCounters } from './containment.ts';
import type { Keyring } from './keyring.ts';
import { MemoryIntentJournal } from './eij.ts';
import type { SessionUsage, StoredContract } from './intent.ts';
import type { IntentPort } from './ports.ts';
import { ApprovalStore } from './approvals.ts';
import { MemoryAuth } from './auth-store.ts';
import { AuditLog } from './audit.ts';
import { MemorySpendIdem } from './containment.ts';
import { ExecutionLedger } from './executions.ts';
import { PolicyStore } from './policy.ts';
import type { Backend, IncidentPort } from './ports.ts';
import { Registry } from './registry.ts';
import type { Incident } from './types.ts';

class MemoryIncidents implements IncidentPort {
  private m = new Map<string, Incident[]>();
  add(i: Incident): void { const l = this.m.get(i.orgId) ?? []; l.push(i); this.m.set(i.orgId, l); }
  list(orgId: string): Incident[] { return [...(this.m.get(orgId) ?? [])]; }
}

/** The default backend: everything in process memory. Zero dependencies. State is lost when the process exits. */
/** Completion C3/C4: in-memory intent contracts, usage and Execution Intent Journal (same semantics as SqliteIntents). */
export class MemoryIntents implements IntentPort {
  journal = new MemoryIntentJournal();
  private contracts = new Map<string, StoredContract>();
  private use = new Map<string, Map<string, { actions: number; micro: number }>>();
  getContract(sessionId: string) { const c = this.contracts.get(sessionId); return c && structuredClone(c); }
  putContract(c: StoredContract, expectedVersion: number): boolean {
    const cur = this.contracts.get(c.sessionId);
    if ((cur?.version ?? 0) !== expectedVersion || c.version !== expectedVersion + 1) return false;
    if (cur && cur.orgId !== c.orgId) return false;
    this.contracts.set(c.sessionId, structuredClone(c)); return true;
  }
  usage(sessionId: string): SessionUsage {
    const u: SessionUsage = { actions: 0, amount: 0, perTool: {} };
    for (const [t, v] of this.use.get(sessionId) ?? []) { u.actions += v.actions; u.amount += v.micro / 1e6; u.perTool[t] = v.actions; }
    return u;
  }
  recordUsage(sessionId: string, tool: string, amount: number | undefined): void {
    const m = this.use.get(sessionId) ?? new Map(); this.use.set(sessionId, m);
    const v = m.get(tool) ?? { actions: 0, micro: 0 }; v.actions += 1; v.micro += Math.round((amount ?? 0) * 1e6); m.set(tool, v);
  }
}

export class MemoryDlpPolicies {
  private m = new Map<string, { version: number; policy: import('./dlp.ts').DlpPolicy; updatedBy: string; updatedAt: number }>();
  get(orgId: string) { const v = this.m.get(orgId); return v && structuredClone(v); }
  put(orgId: string, policy: import('./dlp.ts').DlpPolicy, expectedVersion: number, by: string, at: number): boolean {
    if ((this.m.get(orgId)?.version ?? 0) !== expectedVersion) return false;
    this.m.set(orgId, { version: expectedVersion + 1, policy: structuredClone(policy), updatedBy: by, updatedAt: at }); return true;
  }
}

export function createMemoryBackend(key: Buffer | string, keyring?: Keyring): Backend {
  const registry = new Registry();
  return {
    kind: 'memory', registry, policies: new PolicyStore(), approvals: new ApprovalStore(key, keyring), audit: new AuditLog(key, keyring),
    ledger: new ExecutionLedger(), spend: new MemorySpendIdem(), incidents: new MemoryIncidents(), intents: new MemoryIntents(), counters: new MemoryCounters(), dlpPolicies: new MemoryDlpPolicies(), auth: new MemoryAuth(registry.users), tx: (fn) => fn(), txDurable: async (fn) => fn(), close() {},
  };
}

let processDefault: ((key: Buffer | string, keyring?: Keyring) => Backend) | undefined;
/**
 * Process-wide override of the backend a `new Firewall({ signingKey })` gets when no `backend` is passed.
 * Production default stays in-memory. Used to run the whole test-suite against another backend, and by embedders
 * that want every Firewall in the process to be durable. Pass `undefined` to restore the in-memory default.
 */
export function setDefaultBackend(factory: ((key: Buffer | string, keyring?: Keyring) => Backend) | undefined): void { processDefault = factory; }
export function resolveBackend(key: Buffer | string, keyring?: Keyring): Backend { return (processDefault ?? createMemoryBackend)(key, keyring); }

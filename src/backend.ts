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
export function createMemoryBackend(key: Buffer | string): Backend {
  const registry = new Registry();
  return {
    kind: 'memory', registry, policies: new PolicyStore(), approvals: new ApprovalStore(key), audit: new AuditLog(key),
    ledger: new ExecutionLedger(), spend: new MemorySpendIdem(), incidents: new MemoryIncidents(), auth: new MemoryAuth(registry.users), tx: (fn) => fn(), close() {},
  };
}

let processDefault: ((key: Buffer | string) => Backend) | undefined;
/**
 * Process-wide override of the backend a `new Firewall({ signingKey })` gets when no `backend` is passed.
 * Production default stays in-memory. Used to run the whole test-suite against another backend, and by embedders
 * that want every Firewall in the process to be durable. Pass `undefined` to restore the in-memory default.
 */
export function setDefaultBackend(factory: ((key: Buffer | string) => Backend) | undefined): void { processDefault = factory; }
export function resolveBackend(key: Buffer | string): Backend { return (processDefault ?? createMemoryBackend)(key); }

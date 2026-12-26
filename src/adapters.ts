import type { ImpactMetadata } from './impact.ts';
export interface AdapterContext {
  orgId: string; agentId: string; correlationId: string;
  /** Stable id of this execution. Adapters SHOULD forward it (with idempotencyKey) downstream so a retry is deduplicated THERE too. */
  executionId?: string;
  /** What the caller chose. For payments, deletions and other operations it is AIF's own key instead (the same as stableIdempotencyKey): a name an agent
   *  picked must never decide whether the provider pays, or whose answer it gives. */
  idempotencyKey?: string;
  /** Completion C4: the client's stable logical request id and the key derived from (org, requestId, op_hash). Forward the
   *  stable key as the provider idempotency key: it survives re-authorization, unlike executionId. */
  requestId?: string; stableIdempotencyKey?: string;
  /** Aborted on timeout. Cooperative only: an adapter may ignore it, so a timeout never proves cancellation. */
  signal?: AbortSignal;
}
/** Throw this ONLY when the adapter can PROVE no side effect occurred (e.g. rejected before the downstream committed). Any other failure of a side-effecting tool is treated as outcome-UNKNOWN. */
export class AdapterRejected extends Error {}

/**
 * Execution adapter contract. The gateway only calls adapters AFTER a verified, single-use execution token.
 * mode 'unconfigured' adapters are never executed (fail closed).
 */
export interface Adapter {
  name: string;
  mode: 'live' | 'simulated' | 'unconfigured';
  /** Completion C4 (R17RD): the VERIFIED capability class of the provider behind this adapter. Undeclared = 'P4'.
   *  Declaring a class is a claim that must be backed by a provider evaluation (AIF_PROVIDER_CAPABILITY_MATRIX.md). */
  providerClass?: import('./eij.ts').ProviderClass;
  /** How long the provider keeps the idempotency key it was given (its documentation). Undeclared: 24 hours. After that AIF does not count on it. */
  keyLifetimeMs?: number;
  /** C9: where this adapter connects. A live adapter that declares nothing can reach the network only through src/egress.ts. */
  network?: import('./netguard.ts').NetworkDeclaration;
  execute(tool: string, args: Record<string, unknown>, ctx: AdapterContext): Promise<unknown>;
  /** Session 2 (P3+): ask the provider whether the request with this stable idempotency key was applied. */
  queryOutcome?(stableIdempotencyKey: string): Promise<'APPLIED' | 'NOT_FOUND' | 'UNKNOWN'>;
  validateResult(result: unknown): boolean;
  /** Optional: REAL resource metadata for impact assessment (counts, reversibility, systems). Never estimates. */
  describeImpact?(tool: string, args: Record<string, unknown>): Promise<ImpactMetadata>;
}

/** In-memory adapter for tests/demos. Clearly labelled mode 'simulated'; records every call that reaches it. */
export class SimulatedAdapter implements Adapter {
  name: string; mode = 'simulated' as const;
  calls: Array<{ tool: string; args: Record<string, unknown> }> = [];
  handlers: Record<string, (args: Record<string, unknown>) => unknown>;
  impactHandlers: Record<string, (args: Record<string, unknown>) => ImpactMetadata> = {};
  constructor(name: string, handlers: Record<string, (args: Record<string, unknown>) => unknown> = {}) { this.name = name; this.handlers = handlers; }
  async execute(tool: string, args: Record<string, unknown>): Promise<unknown> {
    this.calls.push({ tool, args });
    const h = this.handlers[tool];
    return h ? h(args) : { ok: true };
  }
  validateResult(r: unknown): boolean { return r !== null && typeof r === 'object'; }
  async describeImpact(tool: string, args: Record<string, unknown>): Promise<ImpactMetadata> { const h = this.impactHandlers[tool]; return h ? h(args) : {}; }
}

export class UnconfiguredAdapter implements Adapter {
  name: string; mode = 'unconfigured' as const;
  constructor(name: string) { this.name = name; }
  async execute(): Promise<unknown> { throw new Error('adapter not configured'); }
  validateResult(): boolean { return false; }
}

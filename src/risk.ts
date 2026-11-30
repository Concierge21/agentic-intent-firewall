import type { Risk, ToolKind } from './types.ts';

export interface RiskInput {
  kind: ToolKind; sensitivity?: string; amount?: number;
  tainted: boolean; injectionSuspected: boolean; hasPii: boolean; hasSecrets: boolean; destinationExternal: boolean;
}
const KIND_POINTS: Record<ToolKind, number> = { read: 0, write: 1, network: 1, financial: 2, disclose: 2, destructive: 3, export: 3 };

/** Transparent additive score. It can only TIGHTEN a decision; it never authorizes anything. */
export function assessRisk(i: RiskInput): { level: Risk; score: number; factors: string[] } {
  const factors: string[] = []; let score = 0;
  const add = (n: number, why: string) => { score += n; factors.push(`+${n} ${why}`); };
  add(KIND_POINTS[i.kind], `action kind '${i.kind}'`);
  if (i.sensitivity === 'restricted') add(2, 'restricted data classification');
  else if (i.sensitivity === 'confidential') add(1, 'confidential data classification');
  if (i.amount !== undefined) { if (i.amount > 1000) add(2, 'amount above 1000'); else if (i.amount > 100) add(1, 'amount above 100'); }
  if (i.injectionSuspected) add(3, 'session saw suspected prompt-injection content');
  if (i.tainted) add(2, 'session consumed untrusted external content');
  if (i.hasSecrets) add(3, 'outbound payload contains secrets');
  if (i.hasPii) add(1, 'payload contains PII');
  if (i.destinationExternal) add(1, 'destination outside trusted domains');
  const level: Risk = score >= 6 ? 'CRITICAL' : score >= 4 ? 'HIGH' : score >= 2 ? 'MEDIUM' : 'LOW';
  return { level, score, factors };
}

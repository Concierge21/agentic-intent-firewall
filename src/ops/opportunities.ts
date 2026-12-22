/**
 * Platform v1: opportunity scoring. A transparent weighted sum; every input is 0-5 and visible. An item without a source is
 * refused, and "customer demand" may exceed 1 only when the evidence names a customer conversation, so demand cannot be invented.
 */
import { AifError } from '../types.ts';
export const WEIGHTS = { security: 5, acceptance: 4, demand: 4, commercial: 3, compatibility: 2, complexity: -3, maintenance: -2, risk: -2 } as const;
export type Axis = keyof typeof WEIGHTS;
export interface Opportunity { id: string; title: string; problem: string; kind: 'security' | 'integration' | 'product' | 'commercial' | 'reject'; scores: Record<Axis, number>; sources: Array<{ url?: string; ref?: string; type: 'primary' | 'vendor' | 'press' | 'internal' | 'customer' }> }
export interface Ranked extends Opportunity { score: number; evidenceQuality: 'strong' | 'moderate' | 'weak'; recommendation: 'PROPOSE' | 'VALIDATE_FIRST' | 'WATCH' | 'DO_NOT_BUILD' }
export function rank(items: unknown): Ranked[] {
  if (!Array.isArray(items) || items.length > 60) throw new AifError('INVALID', 'opportunity list');
  const out = items.map((o: any): Ranked => {
    if (typeof o?.id !== 'string' || typeof o.title !== 'string' || typeof o.problem !== 'string' || !o.problem) throw new AifError('INVALID', 'opportunity needs id, title and problem');
    if (!Array.isArray(o.sources) || !o.sources.length || o.sources.some((s: any) => !s || (!s.url && !s.ref))) throw new AifError('INVALID', `${o.id}: no source, not recorded`);
    for (const a of Object.keys(WEIGHTS)) { const v = o.scores?.[a]; if (!Number.isInteger(v) || v < 0 || v > 5) throw new AifError('INVALID', `${o.id}: score '${a}' must be 0-5`); }
    if (o.scores.demand > 1 && !o.sources.some((s: any) => s.type === 'customer')) throw new AifError('INVALID', `${o.id}: demand above 1 needs customer evidence`);
    const score = (Object.keys(WEIGHTS) as Axis[]).reduce((t, a) => t + WEIGHTS[a] * o.scores[a], 0);
    const types = new Set(o.sources.map((s: any) => s.type)); const evidenceQuality = types.has('customer') || types.has('primary') || types.has('internal') ? (o.sources.length > 1 ? 'strong' : 'moderate') : 'weak';
    return { ...o, score, evidenceQuality, recommendation: o.kind === 'reject' ? 'DO_NOT_BUILD' : evidenceQuality === 'weak' ? 'WATCH' : o.kind === 'commercial' || o.scores.acceptance + o.scores.security < 4 ? 'VALIDATE_FIRST' : 'PROPOSE' };
  });
  return out.sort((a, b) => b.score - a.score || (a.id < b.id ? -1 : 1));
}

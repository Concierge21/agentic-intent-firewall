import type { Severity } from './types.ts';

export interface Anomaly { code: string; severity: Severity; detail: string; evidence: Record<string, unknown> }
interface Profile { allowed: number; tools: Map<string, number>; destinations: Set<string>; maxAmount: number; cur: { bucket: number; count: number }; windows: number[]; blocks: number[] }
const MIN = 60_000, BLOCK_WINDOW = 5 * MIN;

/**
 * Per-agent behavioral baseline. ALERT-ONLY: anomalies raise audit events/incidents but never change an
 * authorization decision. Only AUTHORIZED calls enter the baseline, so an attacker's blocked attempts can't teach it.
 */
export class Baselines {
  private p = new Map<string, Profile>();
  private minHistory: number;
  constructor(minHistory = 20) { this.minHistory = minHistory; }

  check(agentId: string, e: { tool: string; amount?: number; destination?: string }, now: number): Anomaly[] {
    const p = this.p.get(agentId); if (!p) return [];
    const out: Anomaly[] = [];
    const recentBlocks = p.blocks.filter((t) => t > now - BLOCK_WINDOW).length;
    if (recentBlocks >= 5) out.push({ code: 'REPEATED_BLOCKS', severity: 'high', detail: `${recentBlocks} blocked actions in the last 5 minutes`, evidence: { recentBlocks } });
    if (p.allowed < this.minHistory) return out;                                 // still learning: no behavioral judgement
    if (!p.tools.has(e.tool)) out.push({ code: 'NEW_TOOL', severity: 'medium', detail: `First use of '${e.tool}' after ${p.allowed} baseline calls`, evidence: { knownTools: [...p.tools.keys()] } });
    if (e.destination && !p.destinations.has(e.destination)) out.push({ code: 'NEW_DESTINATION', severity: 'medium', detail: `First outbound destination '${e.destination}'`, evidence: { knownDestinations: [...p.destinations] } });
    if (e.amount !== undefined && p.maxAmount > 0 && e.amount > 3 * p.maxAmount) out.push({ code: 'AMOUNT_SPIKE', severity: 'high', detail: `Amount ${e.amount} is more than 3x the largest historical amount (${p.maxAmount})`, evidence: { maxAmount: p.maxAmount, amount: e.amount } });
    const bucket = Math.floor(now / MIN);
    const cur = (p.cur.bucket === bucket ? p.cur.count : 0) + 1;
    if (p.windows.length >= 5) {
      const mean = p.windows.reduce((a, b) => a + b, 0) / p.windows.length;
      const sd = Math.sqrt(p.windows.reduce((a, b) => a + (b - mean) ** 2, 0) / p.windows.length);
      const limit = Math.max(10, mean + 3 * sd);
      if (cur > limit) out.push({ code: 'VOLUME_SPIKE', severity: 'medium', detail: `${cur} calls this minute vs baseline mean ${mean.toFixed(1)} (threshold ${limit.toFixed(1)})`, evidence: { current: cur, mean, sd, windows: p.windows.length } });
    }
    return out;
  }
  observe(agentId: string, e: { tool: string; amount?: number; destination?: string }, outcome: 'allowed' | 'blocked' | 'other', now: number): void {
    let p = this.p.get(agentId);
    if (!p) { p = { allowed: 0, tools: new Map(), destinations: new Set(), maxAmount: 0, cur: { bucket: -1, count: 0 }, windows: [], blocks: [] }; this.p.set(agentId, p); }
    const bucket = Math.floor(now / MIN);
    if (p.cur.bucket !== bucket) { if (p.cur.count > 0) { p.windows.push(p.cur.count); if (p.windows.length > 60) p.windows.shift(); } p.cur = { bucket, count: 0 }; }
    p.cur.count++;
    if (outcome === 'allowed') {
      p.allowed++; p.tools.set(e.tool, (p.tools.get(e.tool) ?? 0) + 1);
      if (e.destination) p.destinations.add(e.destination);
      if (e.amount !== undefined) p.maxAmount = Math.max(p.maxAmount, e.amount);
    } else if (outcome === 'blocked') { p.blocks.push(now); p.blocks = p.blocks.filter((t) => t > now - BLOCK_WINDOW); }
  }
}

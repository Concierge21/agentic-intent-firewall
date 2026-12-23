/**
 * One operating cycle (finding AUD-9). The agents do not depend on each other: one that crashes, hangs or cannot start is reported, and the others
 * still run. Defense runs first, so nothing before it can keep it from running, and again when a change waits for it.
 */
import type { OpsBroker } from './broker.ts';
import type { RunReport } from './agents.ts';
import { runAgentProcess } from './spawn.ts';
type Run = typeof runAgentProcess;
export async function runCycle(b: OpsBroker, sock: string, x: { propose?: unknown; note?: (line: string) => void; run?: Run; timeoutMs?: number } = {}): Promise<{ reports: RunReport[]; failed: string[] }> {
  const reports: RunReport[] = [], failed: string[] = [];
  const go = async (role: Parameters<Run>[2], o: Parameters<Run>[3] = {}) => {
    const t = performance.now(), said = (s: string) => x.note?.(`${role}: ${s} (${Math.round(performance.now() - t)} ms)`);
    try { const r = await (x.run ?? runAgentProcess)(b, sock, role, { timeoutMs: x.timeoutMs, ...o }); reports.push(r); said(r.ok ? 'ok' : 'attention'); }
    catch (e) { const why = (e as Error).message.slice(0, 200); reports.push({ role, ok: false, did: [], refusedOrHeld: [], summary: { error: why } }); failed.push(`${role}: did not finish: ${why}`); said(`FAILED: ${why}`); }
  };
  await go('defense'); await go('maintenance', x.propose === undefined ? {} : { input: { propose: x.propose } });
  await go('backup'); await go('verifier'); await go('backup', { step: 'readiness' }); await go('research');
  if (b.changes().some((v) => v.state === 'IN_PROGRESS' && v.missing.includes('security review'))) await go('defense');
  return { reports, failed };
}

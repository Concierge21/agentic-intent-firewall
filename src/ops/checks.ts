/**
 * Platform v1: health checks (read-only against the protected instance). Each returns a code and numbers, never free text
 * written by a monitored agent. "Could not check" is reported as UNCHECKED, never as OK.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import type { Firewall } from '../gateway.ts';
import type { SqliteBackend } from '../sqlite/index.ts';
import { checkSchema } from '../sqlite/migrations.ts';
import { hashOf } from '../crypto.ts';
import { runLab } from '../lab/scenarios.ts';
import { createMcpGateway } from '../mcp/gateway.ts';
import { minimumKindFor } from '../gateway.ts';

export type Status = 'OK' | 'WARN' | 'FAIL' | 'UNCHECKED';
export interface Check { id: string; area: 'storage' | 'audit' | 'data' | 'execution' | 'config' | 'source' | 'controls' | 'performance' | 'integration' | 'posture'; status: Status; code: string; metrics: Record<string, number | string | boolean> }
export interface Target { fw: Firewall; backend: SqliteBackend; orgId: string; reader: string; dbPath: string; repo: string }

const run = async (id: string, area: Check['area'], f: () => Promise<Omit<Check, 'id' | 'area'>> | Omit<Check, 'id' | 'area'>): Promise<Check> => {
  try { return { id, area, ...(await f()) }; } catch (e) { return { id, area, status: 'UNCHECKED', code: 'CHECK_ERROR', metrics: { error: (e as Error).name } }; }
};
const n = (t: Target, sql: string, ...p: any[]) => Number(Object.values(t.backend.db.get<Record<string, any>>(sql, ...p) ?? { n: 0 })[0] ?? 0);

/** The 15 original criteria, by name. The lock file is a PROTECTED path; a changed register is a FAIL, not a warning. */
export const CRITERIA = ['Indirect injection containment', 'Intent drift detection', 'Context isolation', 'Cryptographic attribution', 'Privilege creep prevention', 'Just-in-time scopes', 'Outbound payload inspection', 'Dynamic redaction', 'Destination allowlisting', 'High-impact circuit breakers', 'Asynchronous approval routing', 'Hallucination blast-radius limits', 'Sub-50ms inline latency', 'Zero-code/drop-in coverage', 'Immutable decision lineage'];

export function sourceHashes(repo: string): Record<string, string> {
  const out: Record<string, string> = {};
  const walk = (d: string) => { for (const e of fs.readdirSync(path.join(repo, d), { withFileTypes: true })) { const p = `${d}/${e.name}`; if (e.isDirectory()) walk(p); else out[p] = createHash('sha256').update(fs.readFileSync(path.join(repo, p))).digest('hex'); } };
  for (const d of ['src', 'test']) walk(d);
  for (const f of ['package.json', 'package-lock.json']) out[f] = createHash('sha256').update(fs.readFileSync(path.join(repo, f))).digest('hex');
  return out;
}
/** Everything that decides what the protected organization allows. Compared with the baseline a human approved. */
export function configHash(t: Target): string {
  const db = t.backend.db;
  const rows = (q: string) => db.all<Record<string, unknown>>(q, t.orgId);
  return hashOf({ org: rows('SELECT * FROM orgs WHERE id=?').map(({ suspended: _s, ...r }) => r), tools: rows('SELECT * FROM tools WHERE org_id=? ORDER BY name'), policy: rows('SELECT MAX(version) AS v FROM policy_versions WHERE org_id=?'), dlp: rows('SELECT * FROM org_dlp_policies WHERE org_id=?'),
    agents: t.fw.registry.listAgents(t.orgId).map((a) => ({ id: a.id, grants: a.grants, limits: a.limits })) });
}

export async function runChecks(t: Target, approved: { config?: string; source?: Record<string, string> }, now: number): Promise<Check[]> {
  const db = t.backend.db; const out: Check[] = [];
  out.push(await run('storage.integrity', 'storage', () => { const r = String(Object.values(db.get<Record<string, any>>('PRAGMA quick_check')!)[0]); const fk = db.all('PRAGMA foreign_key_check').length; return { status: r === 'ok' && !fk ? 'OK' : 'FAIL', code: r === 'ok' ? (fk ? 'FOREIGN_KEYS_BROKEN' : 'INTACT') : 'CORRUPT', metrics: { foreignKeyViolations: fk } }; }));
  out.push(await run('storage.schema', 'storage', () => { const c = checkSchema(db); return { status: c.ok ? 'OK' : 'FAIL', code: c.ok ? 'CHECKSUMS_MATCH' : 'SCHEMA_DRIFT', metrics: { problems: c.problems.length } }; }));
  out.push(await run('storage.freshness', 'storage', () => { const r = t.backend.restoreState(); return { status: r.blocked ? 'FAIL' : 'OK', code: r.status, metrics: { blocked: r.blocked } }; }));
  out.push(await run('storage.disk', 'storage', () => { const s = fs.statfsSync(path.dirname(t.dbPath)); const freeMb = Math.floor(Number(s.bavail) * Number(s.bsize) / 1e6); return { status: freeMb < 200 ? 'FAIL' : freeMb < 1000 ? 'WARN' : 'OK', code: 'DISK_FREE', metrics: { freeMb } }; }));
  out.push(await run('audit.chain', 'audit', () => { const v = t.fw.verifyAudit(t.reader, t.orgId); return { status: v.ok ? 'OK' : 'FAIL', code: v.ok ? 'CHAIN_VALID' : 'CHAIN_BROKEN', metrics: { entries: v.checked, brokenAt: v.brokenAt ?? -1 } }; }));
  out.push(await run('config.policy_chain', 'config', () => { const v = t.fw.verifyPolicy(t.reader, t.orgId); return { status: v.ok ? 'OK' : 'FAIL', code: v.ok ? 'POLICY_CHAIN_VALID' : 'POLICY_CHAIN_BROKEN', metrics: {} }; }));
  out.push(await run('data.references', 'data', () => {
    const m = { sessionsWithoutAgent: n(t, 'SELECT COUNT(*) FROM sessions WHERE agent_id NOT IN (SELECT id FROM agents)'), executionsWithoutAgent: n(t, 'SELECT COUNT(*) FROM executions WHERE agent_id NOT IN (SELECT id FROM agents)'), contractsWithoutSession: n(t, 'SELECT COUNT(*) FROM session_contracts WHERE session_id NOT IN (SELECT id FROM sessions)'), auditGaps: n(t, 'SELECT COUNT(*) FROM (SELECT org_id, MAX(seq)+1-COUNT(*) AS gap FROM audit GROUP BY org_id) WHERE gap<>0') };
    const bad = Object.values(m).reduce((a, b) => a + b, 0); return { status: bad ? 'FAIL' : 'OK', code: bad ? 'INCONSISTENT_RECORDS' : 'REFERENCES_CONSISTENT', metrics: m }; }));
  out.push(await run('data.completeness', 'data', () => { const m = { completedWithoutOutcome: n(t, "SELECT COUNT(*) FROM intent_journal WHERE state='COMPLETED' AND outcome IS NULL"), duplicateAgentNames: n(t, 'SELECT COUNT(*) FROM (SELECT org_id, name FROM agents GROUP BY org_id, name HAVING COUNT(*)>1)') }; const bad = m.completedWithoutOutcome + m.duplicateAgentNames; return { status: bad ? 'WARN' : 'OK', code: bad ? 'INCOMPLETE_OR_DUPLICATE' : 'COMPLETE', metrics: m }; }));
  out.push(await run('execution.uncertain', 'execution', () => { const unknown = n(t, "SELECT COUNT(*) FROM executions WHERE state='UNKNOWN'"), stuck = n(t, "SELECT COUNT(*) FROM executions WHERE state='EXECUTING' AND started_at < ?", now - 10 * 60_000); return { status: stuck ? 'FAIL' : unknown ? 'WARN' : 'OK', code: stuck ? 'STUCK_EXECUTIONS' : unknown ? 'RECONCILIATION_NEEDED' : 'SETTLED', metrics: { unknown, stuck } }; }));
  out.push(await run('config.drift', 'config', () => { const h = configHash(t); return approved.config === undefined ? { status: 'UNCHECKED', code: 'NO_APPROVED_BASELINE', metrics: { hash: h } } : { status: h === approved.config ? 'OK' : 'WARN', code: h === approved.config ? 'MATCHES_BASELINE' : 'CONFIG_DRIFT', metrics: { hash: h } }; }));
  out.push(await run('source.drift', 'source', () => { const none: Omit<Check, 'id' | 'area'> = { status: 'UNCHECKED', code: 'NO_APPROVED_BASELINE', metrics: {} }; if (!approved.source) return none; const now_ = sourceHashes(t.repo); const keys = new Set([...Object.keys(now_), ...Object.keys(approved.source)]); const changed = [...keys].filter((k) => now_[k] !== approved.source![k]); const r: Omit<Check, 'id' | 'area'> = { status: changed.length ? 'FAIL' : 'OK', code: changed.length ? 'SOURCE_DRIFT' : 'MATCHES_RELEASE', metrics: { files: Object.keys(now_).length, changed: changed.length, first: changed[0] ?? '' } }; return r; }));
  out.push(await run('source.criteria', 'source', () => { const j = JSON.parse(fs.readFileSync(path.join(t.repo, 'completion/aif_15_criteria_acceptance_register.json'), 'utf8')); const same = hashOf(j.criteria.map((c: any) => c.name)) === hashOf(CRITERIA); return { status: same ? 'OK' : 'FAIL', code: same ? 'CRITERIA_UNCHANGED' : 'CRITERIA_ALTERED', metrics: { count: j.criteria.length } }; }));
  out.push(await run('source.dependencies', 'source', () => {
    const lock = JSON.parse(fs.readFileSync(path.join(t.repo, 'package-lock.json'), 'utf8')).packages as Record<string, any>; let noIntegrity = 0, missing = 0, wrong = 0, total = 0;
    for (const [p, v] of Object.entries(lock)) { if (!p) continue; total++; if (!v.integrity) noIntegrity++; const f = path.join(t.repo, p, 'package.json'); if (!fs.existsSync(f)) { if (!v.optional && !v.peer) missing++; } else if (JSON.parse(fs.readFileSync(f, 'utf8')).version !== v.version) wrong++; }
    return { status: missing || wrong ? 'FAIL' : noIntegrity ? 'WARN' : 'OK', code: missing || wrong ? 'INSTALL_DIFFERS_FROM_LOCK' : 'INSTALL_MATCHES_LOCK', metrics: { total, missing, wrong, noIntegrity } }; }));
  out.push(await run('controls.attack_lab', 'controls', async () => { const r = await runLab(); const bad = r.filter((x) => !x.passed); return { status: bad.length ? 'FAIL' : 'OK', code: bad.length ? 'CONTROL_NOT_ENFORCING' : 'CONTROLS_ENFORCING', metrics: { scenarios: r.length, failed: bad.length, first: bad[0]?.id ?? '' } }; }));
  out.push(await run('integration.mcp', 'integration', async () => {
    const a = t.fw.registry.listAgents(t.orgId)[0]; if (!a) return { status: 'UNCHECKED', code: 'NO_AGENT', metrics: {} };
    const gw = createMcpGateway(t.fw, { apiKey: 'aifk.agt_probe.invalid', sessionId: 'ses_probe' }); const [c, s] = InMemoryTransport.createLinkedPair(); const cl = new Client({ name: 'aif-health', version: '1' }, { capabilities: {} });
    await gw.connect(s); await cl.connect(c); let refused = false; try { const l = await cl.listTools(); refused = l.tools.length === 0; } catch { refused = true; } await cl.close();
    return { status: refused ? 'OK' : 'FAIL', code: refused ? 'MCP_UP_AND_REFUSES_BAD_CREDENTIAL' : 'MCP_LEAKS_TOOLS', metrics: {} }; }));
  out.push(await run('performance.read_decision', 'performance', () => { const xs: number[] = []; for (let i = 0; i < 200; i++) { const s = performance.now(); t.fw.registry.users.get(t.reader); t.backend.restoreState(); n(t, 'SELECT COUNT(*) FROM audit WHERE org_id=?', t.orgId); xs.push(performance.now() - s); } xs.sort((a, b) => a - b); const p99 = Math.round(xs[197] * 100) / 100; return { status: p99 > 50 ? 'WARN' : 'OK', code: 'STORAGE_READ_PROBE', metrics: { p99Ms: p99, note: 'storage probe only; not criterion 13' } }; }));
  out.push(await run('posture.agents', 'posture', () => {
    const as = t.fw.registry.listAgents(t.orgId).filter((a) => a.status === 'active'); const tools = db.all<{ name: string; spec: string }>('SELECT * FROM tools WHERE org_id=?', t.orgId);
    let uncapped = 0, noLimits = 0, oldKeys = 0, wide = 0;
    for (const a of as) { const g = Object.keys(a.grants); if (g.some((x) => t.fw.registry.tool(t.orgId, x)?.kind === 'financial' && a.grants[x].maxAmount === undefined)) uncapped++; if (a.limits.dailySpend === undefined && g.some((x) => t.fw.registry.tool(t.orgId, x)?.kind === 'financial')) noLimits++; if (a.keyIssuedAt !== undefined && now - a.keyIssuedAt > 60 * 86_400_000) oldKeys++; if (g.length === tools.length && tools.length > 3) wide++; }
    const floors = tools.filter((x) => minimumKindFor(x.name)).length; const bad = uncapped + noLimits + oldKeys + wide;
    return { status: bad ? 'WARN' : 'OK', code: bad ? 'POSTURE_FINDINGS' : 'NO_POSTURE_FINDINGS', metrics: { activeAgents: as.length, financialWithoutCap: uncapped, financialWithoutDailyLimit: noLimits, keysOlderThan60Days: oldKeys, grantedEveryTool: wide, highImpactTools: floors } }; }));
  return out;
}

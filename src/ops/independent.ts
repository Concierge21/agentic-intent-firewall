/**
 * Platform v1: the verifier's OWN logic. Deliberately imports nothing from the engine: it reads raw storage, has its own
 * canonical form, and re-derives every hash, so a bug in (or a change to) the engine's verifier does not hide itself here.
 * It is separate code by the same author on the same host. It is NOT independent review or certification.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createHash } from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';

const h = (s: string | Buffer) => createHash('sha256').update(s).digest('hex');
function canon(v: unknown): string {
  if (v === null || v === undefined) return 'null';
  if (Array.isArray(v)) { let s = '['; v.forEach((x, i) => { s += (i ? ',' : '') + canon(x); }); return s + ']'; }
  if (typeof v === 'object') { const parts: string[] = []; for (const k of Object.keys(v as object).sort()) { const x = (v as any)[k]; if (x !== undefined) parts.push(`${JSON.stringify(k)}:${canon(x)}`); } return `{${parts.join(',')}}`; }
  return JSON.stringify(v);
}
export interface ChainFact { org: string; entries: number; ok: boolean; problem?: string; head: string }
export function recomputeChains(dbPath: string): ChainFact[] {
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const orgs = (db.prepare('SELECT DISTINCT org_id AS o FROM audit ORDER BY o').all() as any[]).map((r) => String(r.o));
    return orgs.map((org) => {
      let prev = 'GENESIS', i = 0;
      for (const r of db.prepare('SELECT * FROM audit WHERE org_id=? ORDER BY seq').all(org) as any[]) {
        const fail = (problem: string): ChainFact => ({ org, entries: i, ok: false, problem, head: prev });
        if (Number(r.seq) !== i) return fail(`missing entry ${i}`);
        if (r.prev_hash !== prev) return fail(`link broken at ${i}`);
        if (h(canon({ seq: Number(r.seq), ts: Number(r.ts), orgId: r.org_id, type: r.type, correlationId: r.correlation_id, data: JSON.parse(r.data), prevHash: r.prev_hash })) !== r.hash) return fail(`content altered at ${i}`);
        prev = r.hash; i++;
      }
      return { org, entries: i, ok: true, head: prev };
    });
  } finally { db.close(); }
}
/** Truncation shows only against something remembered from before: compare with previously recorded heads. */
export function compareWithEarlier(now: ChainFact[], earlier: Array<{ org: string; entries: number; head: string }>, dbPath: string): string[] {
  const db = new DatabaseSync(dbPath, { readOnly: true }); const out: string[] = [];
  try { for (const e of earlier) { if (!e.entries) continue; const cur = now.find((x) => x.org === e.org); if (!cur || cur.entries < e.entries) { out.push(`${e.org}: history is shorter than recorded earlier`); continue; } const r = db.prepare('SELECT hash FROM audit WHERE org_id=? AND seq=?').get(e.org, e.entries - 1) as any; if (r?.hash !== e.head) out.push(`${e.org}: entry ${e.entries - 1} differs from the recorded one`); } } finally { db.close(); }
  return out;
}
/** Own check of a recovery point: bytes, chains, and that its history is a true prefix of the live history. */
export function checkPoint(dir: string, id: string, livePath: string, open?: (sealed: string, to: string) => void): { ok: boolean; problems: string[]; entries: number } {
  const problems: string[] = []; let entries = 0, work = '';
  if (!/^rp-\d{8}t\d{9}z$/.test(id)) return { ok: false, problems: ['invalid id'], entries };
  try {
    const m = JSON.parse(fs.readFileSync(path.join(dir, `${id}.json`), 'utf8')); const stored = path.join(dir, path.basename(String(m.file)));
    if (h(fs.readFileSync(stored)) !== m.sha256) problems.push('file bytes differ from the manifest');
    let f = stored; if (open && stored.endsWith('.aifbak')) { work = fs.mkdtempSync(path.join(dir, 'work-')); f = path.join(work, 'opened.db'); open(stored, f); }   // opening is not judging: every check below is this file's own
    const db = new DatabaseSync(f, { readOnly: true }); const q = String(Object.values(db.prepare('PRAGMA integrity_check').get() as object)[0]); db.close(); if (q !== 'ok') problems.push('storage integrity check failed');
    const mine = recomputeChains(f); for (const c of mine) { entries += c.entries; if (!c.ok) problems.push(`${c.org}: ${c.problem}`); }
    problems.push(...compareWithEarlier(recomputeChains(livePath), mine.map((c) => ({ org: c.org, entries: c.entries, head: c.head })), livePath).map((p) => `live history diverges from the point: ${p}`));
  } catch (e) { problems.push(`unreadable: ${(e as Error).name}`); }
  finally { if (work) fs.rmSync(work, { recursive: true, force: true }); }
  return { ok: !problems.length, problems, entries };
}

/**
 * Does a webhook notice about an approval show what the call was about? For tests only; AIF does not use it.
 *
 * A search for "450" in the whole notice also finds these digits by chance in the random approval and agent id (about once in 180 runs).
 * Since NTF-1 a notice has no field for a text and no agent id; its two random values are the approval's id and its own.
 * Here nothing is left out because it looks random: the test knows both ids from elsewhere, and each may only be exactly itself, in its own field.
 * The signature has to be the right one for this body. Everything else (category, risk, times, the fixed sentence, any new field, field names) is searched, in the same ways as the audit record.
 */
import { createHmac } from 'node:crypto';
import { shows } from './audit-exposure.ts';

const FIELDS = ['v', 'id', 'event', 'workflow', 'status', 'approvalRequired', 'at', 'expiresAt', 'category', 'risk', 'details'];
export interface Notice { body: string; headers: Record<string, unknown> }
/** `secrets`: values of the call, digits or words, at least three characters. Gives back where one shows, never the value. */
export function noticeExposures(n: Notice, known: { approvalId: string; noticeId: string; secret: string }, secrets: Array<string | number>): string[] {
  const wanted = secrets.map((x) => String(x).replace(/[^\p{L}\p{N}]/gu, '')); if (!wanted.length || wanted.some((x) => x.length < 3)) throw new Error('at least one value of three characters or more');
  const own: Record<string, string> = { workflow: known.approvalId, id: known.noticeId }; for (const [k, r] of [['workflow', /^apr_[0-9a-f]{16}$/], ['id', /^ntf_[0-9a-f]{32}$/]] as const) if (!r.test(own[k])) throw new Error(`${k} is not one of AIF's`);
  const body = JSON.parse(n.body); if (!body || typeof body !== 'object' || Array.isArray(body) || JSON.stringify(body) !== n.body) throw new Error('not a notice as AIF writes it');
  const found = new Set<string>(), has = (s: string) => wanted.some((x) => shows(s, x) || shows(s.toLowerCase(), x.toLowerCase())), hit = (p: string) => found.add(has(p) ? '(field name)' : p || '(notice)');
  for (const k of Object.keys(body)) if (!FIELDS.includes(k)) hit(k);      // a new field is looked at by a person first
  const walk = (v: unknown, path: string): string => {
    if (v && typeof v === 'object') {
      const before = found.size, parts = Object.entries(v).map(([k, x]) => { const p = path ? `${path}.${k}` : k; if (!Array.isArray(v) && has(k)) hit(p); return walk(x, p); });
      const all = parts.join(''); if (found.size === before && has(all)) hit(path); return all;
    }
    const s = String(v ?? ''); if (Object.hasOwn(own, path) && v === own[path]) return ''; if (Object.hasOwn(own, path) || has(s)) hit(path); return s;
  };
  walk(body, '');
  for (const [k, v] of Object.entries(n.headers)) if (k.startsWith('x-')) { if (k === 'x-aif-signature' ? v !== `sha256=${createHmac('sha256', known.secret).update(n.body).digest('hex')}` : has(k) || has(String(v))) hit(k); }
  return [...found];
}

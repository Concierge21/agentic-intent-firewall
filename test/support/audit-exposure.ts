/**
 * Does an exported audit record show a number that must stay hidden? For tests only; AIF does not use it.
 *
 * A search for the digits in the whole record also finds them by chance inside random ids, hashes and signatures (about once in 1,600 runs for six digits).
 * So the record is read field by field. A value is left out only when BOTH hold:
 *   - it stands in a field that AIF fills itself (OPAQUE; the exact place, so an `agentId` inside the arguments is searched), and
 *   - it has exactly the form AIF gives it, and does not look like a number that was only filled up to that form.
 * Everything else is searched, field names too: as written, in other digits and widths, with separators, backwards, in base64, hexadecimal, percent, HTML and \u codes, and in pieces across neighbouring fields.
 * It does not know the engine's own code (src/dlp.ts, src/normalize.ts), so a mistake there does not hide itself here.
 * Limits: six digits inside a value with a random form in one of these fields cannot be told from chance; pieces in different entries, and codes not named above, are not found.
 */
const HASH = /^[0-9a-f]{64}$/, id = (prefix: string, digits: number) => new RegExp(`^${prefix}_[0-9a-f]{${digits}}$`);
const SES = id('ses', 16);
export const OPAQUE: Record<string, RegExp[]> = {
  hash: [HASH], prevHash: [HASH, /^GENESIS$/], sig: [HASH, /^k2:audit-v\d+-[0-9a-f]{8}:[0-9a-f]{64}$/], correlationId: [id('cor', 24), SES],
  'data.agentId': [id('agt', 12)], 'data.sessionId': [SES], 'data.credentialId': [id('crd', 24)], 'data.family': [id('fam', 24)], 'data.incidentId': [id('inc', 12)], 'data.executionId': [id('jti', 24)],
  'data.argsHash': [HASH], 'data.opHash': [HASH], 'data.resultHash': [HASH], 'data.policyHash': [HASH], 'data.termsHash': [HASH], 'data.patternsHash': [HASH], 'data.instructionHash': [HASH], 'data.intentContractHash': [HASH], 'data.intentContract': [HASH], 'data.provenance.instructionHash': [HASH],
};
/** The digits of every script as 0 to 9: they stand in groups of ten. */
const plain = (s: string) => s.normalize('NFKC').replace(/\p{Nd}/gu, (c) => { let n = 0; for (let p = c.codePointAt(0)! - 1; /\p{Nd}/u.test(String.fromCodePoint(p)); p--) n++; return String(n % 10); });
const compact = (s: string) => plain(s).replace(/[^\p{L}\p{N}]/gu, '');
function decoded(s: string): string[] {
  const out: string[] = [], change = (t: string) => { if (t !== s) out.push(t); };
  change(s.replace(/(?:%[0-9a-f]{2})+/gi, (m) => Buffer.from(m.replaceAll('%', ''), 'hex').toString('utf8')));
  change(s.replace(/&#(?:x([0-9a-f]{1,6})|(\d{1,7}));?/gi, (m, h, d) => { const n = h ? parseInt(h, 16) : Number(d); return n <= 0x10ffff ? String.fromCodePoint(n) : m; }));
  change(s.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, u, x) => String.fromCharCode(parseInt(u ?? x, 16))));
  for (const [m] of s.matchAll(/[A-Za-z0-9+/_-]{8,}/g)) for (let i = 0; i < 4; i++) out.push(Buffer.from(m.slice(i), 'base64').toString('utf8'));      // it may begin in the middle of a word
  for (const [m] of s.matchAll(/(?:[0-9a-f][\s:]?){12,}/gi)) for (let i = 0; i < 2; i++) out.push(Buffer.from(m.replace(/[\s:]/g, '').slice(i), 'hex').toString('utf8'));
  return out;
}
export const shows = (s: string, n: string, depth = 3): boolean => { const c = compact(s); return c.includes(n) || c.includes([...n].reverse().join('')) || (depth > 0 && decoded(s).some((x) => shows(x, n, depth - 1))); };
/** The form is right, but the number was only filled up to it: agt_000000104711. */
const filledUp = (s: string, n: string) => { const body = s.replace(/^k2:.*:|^[a-z]+_/, ''); return body.includes(n) && new Set(body.replace(n, '')).size <= 1; };

/** Where the number shows: `line: field`, never the value. Empty when it does not. */
export function exposures(jsonl: string, digits: string): string[] {
  if (!/^\d{5,}$/.test(digits)) throw new Error('at least five digits: fewer are found everywhere');
  if (!jsonl) throw new Error('an empty record proves nothing');
  const found: string[] = [];
  jsonl.split('\n').forEach((line, i) => {
    const entry = JSON.parse(line); if (!entry || typeof entry !== 'object' || Array.isArray(entry) || JSON.stringify(entry) !== line) throw new Error(`line ${i + 1} is not a record as AIF writes it`);
    const hit = (path: string) => found.push(`${i + 1}: ${shows(path, digits) ? '(field name)' : path || '(entry)'}`);
    /** Gives back the searched text of everything below, to find pieces across fields. */
    const walk = (v: unknown, path: string): string => {
      if (v && typeof v === 'object') {
        const before = found.length, parts = Object.entries(v).map(([k, x]) => { const p = path ? `${path}.${k}` : k; if (!Array.isArray(v) && shows(k, digits)) hit(p); return walk(x, p); });
        const all = parts.join(''); if (found.length === before && shows(all, digits)) hit(path); return all;
      }
      const s = String(v ?? '');
      if (typeof v === 'string' && Object.hasOwn(OPAQUE, path) && OPAQUE[path].some((r) => r.test(s))) { if (filledUp(s, digits)) hit(path); return ' '; }
      if (shows(s, digits)) hit(path); return s;
    };
    walk(entry, '');
  });
  return found;
}

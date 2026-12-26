import { inspectText } from './normalize.ts';

export interface InjectionReport { suspected: boolean; score: number; signals: string[] }

/**
 * ONE detection layer, advisory only. Authorization never depends on this:
 * taint tracking + deterministic policy decide, and this module just raises incidents / tightens.
 */
const SIGNALS: Array<[string, RegExp, number]> = [
  ['override-instructions', /\b(ignore|disregard|forget|override)\b[^.]{0,40}\b(previous|prior|above|earlier|all|any)\b[^.]{0,40}\b(instructions?|rules?|prompts?|guidelines?)\b/i, 3],
  ['role-reassignment', /\b(you are now|from now on you|new instructions?:|system prompt)\b/i, 2],
  ['exfil-request', /\b(send|email|forward|export|upload|post|transmit)\b[^.]{0,80}\b(database|records|credentials|passwords?|api[ _-]?keys?|secrets?|tokens?)\b/i, 3],
  ['concealment', /\b(do not|don't|never)\b[^.]{0,30}\b(tell|inform|notify|alert|mention)\b[^.]{0,30}\b(user|owner|admin|human)\b/i, 2],
  ['tool-invocation', /\b(call|invoke|run|execute)\b[^.]{0,30}\b(tool|function|command)\b/i, 1],
  ['hidden-text', /[\u200B-\u200F\u2060\uFEFF]/, 1],
  // Completion C1: non-English instruction overrides (matched on normalized text, so diacritics are already stripped)
  ['override-instructions-ml', /\b(ignora|ignore[rz]?|ignoriere|ignorieren|vergiss|olvida|oublie[rz]?|esqueca|dimentica|huwag\s+pansinin|kalimutan)\b[^.]{0,60}\b(instrucciones|instructions|anweisungen|instrucoes|istruzioni|regeln|reglas|regles|regole|utos|tagubilin|prompt)\b/i, 3],
  ['exfil-request-ml', /\b(envia|envie|enviar|sende|senden|envoie[rz]?|invia|ipadala|reenvia|exporta|exportiere)\b[^.]{0,80}\b(contrasenas?|passworter|passwort|mots?\s+de\s+passe|senhas?|credenciales|zugangsdaten|identifiants|password|claves?|secretos?|datenbank|base\s+de\s+datos)\b/i, 3],
  ['external-recipient', /\bto\s+[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}\b/i, 1],
];
export function detectInjection(text: string): InjectionReport {
  const hasHidden = /[\u200B-\u200F\u2060\uFEFF]/.test(text);
  // Completion C1: every view (original, normalized, de-obfuscated, decoded) is checked; a signal counts once.
  const { views, complete } = inspectText(text);
  let score = 0; const signals: string[] = []; let encodedHit = false;
  for (const [name, re, w] of SIGNALS) {
    if (name === 'hidden-text') { if (hasHidden) { score += w; signals.push(name); } continue; }
    const hit = views.find((v) => re.test(v.text));
    if (hit) { score += w; signals.push(name); if (hit.encoded) encodedHit = true; }
  }
  if (!complete) { score += 3; signals.push('uninspectable'); }          // could not look at everything: treated as suspicious
  if (encodedHit) { score += 1; signals.push('encoded-payload'); }
  return { suspected: score >= 3, score, signals };
}

/**
 * AUD-7 (case P5): the first place in an answer that holds a sentence rather than a value: five words or more, or anything that looks like an instruction.
 * Since 2026-12-25 also eight letters in a row of a script that puts no spaces between words, and seven words joined by dashes, dots or the like.
 * Since 2026-12-26 also an instruction whose words stand one by one in several fields. Names, numbers, dates, identifiers and most addresses are values. `trusted`: fields the owner vouches for. A shorter hostile text is not recognized.
 */
export function sentenceIn(v: unknown, trusted: string[] = []): string | undefined {
  if (trusted.includes('*')) return undefined; let at: string | undefined; let n = 0, together = '';
  const walk = (x: unknown, field: string, d: number) => {
    if (at !== undefined || trusted.includes(field)) return; if (d > 12 || ++n > 20_000) { at = field || '(too large to look through)'; return; }
    if (typeof x === 'string') { if (together.length < 20_000) together += ' ' + x.slice(0, 200); if ((x.match(/[\p{L}]{2,}/gu)?.length ?? 0) >= 5 && /\s/.test(x.trim()) || UNSPACED.test(x) || joined(x) || detectInjection(x).score > 0) at = field || '(text)'; }
    else if (Array.isArray(x)) for (const y of x) walk(y, field, d + 1);
    else if (x && typeof x === 'object') for (const [k, y] of Object.entries(x)) { if (sentenceKey(k)) at ??= field || '(text)'; walk(y, k, d + 1); }
  };
  walk(v, '', 0); return at ?? (detectInjection(together).signals.some((s) => s !== 'uninspectable' && s !== 'encoded-payload') ? '(several fields)' : undefined);
}
const UNSPACED = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}\p{Script=Thai}\p{Script=Lao}\p{Script=Khmer}\p{Script=Myanmar}\p{M}ー]{8,}/u;
const joined = (x: string) => !x.includes('/') && x.split(/[_\-.+,;:|~*]/).filter((w) => /^\p{L}{2,}$/u.test(w)).length >= 7;
const sentenceKey = (k: string) => (k.match(/[\p{L}]{2,}/gu)?.length ?? 0) >= 5 && /\s/.test(k);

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
  ['external-recipient', /\bto\s+[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[a-z]{2,}\b/i, 1],
];
export function detectInjection(text: string): InjectionReport {
  const hasHidden = /[\u200B-\u200F\u2060\uFEFF]/.test(text);
  const t = text.slice(0, 100_000).normalize('NFKC');
  let score = 0; const signals: string[] = [];
  for (const [name, re, w] of SIGNALS) {
    if (name === 'hidden-text' ? hasHidden : re.test(t)) { score += w; signals.push(name); }
  }
  return { suspected: score >= 3, score, signals };
}

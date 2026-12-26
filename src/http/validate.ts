/**
 * Strict input validation for the HTTP API (no dependency). Every body, query string and path parameter is checked against
 * a schema that REJECTS unknown fields. JSON is parsed by JSON.parse and then walked: depth, node count, string length and
 * dangerous keys (__proto__, constructor, prototype) are bounded/refused before any handler sees the value.
 */
export type Schema =
  | { t: 'string'; min?: number; max: number; re?: RegExp; enum?: readonly string[] }
  | { t: 'int'; min?: number; max?: number }
  | { t: 'number'; min?: number; max?: number }
  | { t: 'bool' }
  | { t: 'array'; items: Schema; max: number }
  | { t: 'object'; props: Record<string, Schema>; required?: readonly string[] }
  /** Free-form JSON object (tool arguments, policy rules, grants): structure is validated by the ENGINE; here only size/shape limits apply. */
  | { t: 'json-object' }
  | { t: 'json-array' };

export class ValidationError extends Error { field: string; constructor(field: string, msg: string) { super(msg); this.field = field; } }
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
export const LIMITS = { depth: 24, nodes: 20_000, string: 10_000, key: 200 };

/** JSON.parse + structural limits. Throws ValidationError. */
export function parseJson(text: string): unknown {
  let v: unknown;
  try { v = JSON.parse(text); } catch { throw new ValidationError('body', 'malformed JSON'); }
  let nodes = 0;
  const walk = (x: unknown, d: number, path: string): void => {
    if (++nodes > LIMITS.nodes) throw new ValidationError('body', 'JSON has too many elements');
    if (d > LIMITS.depth) throw new ValidationError(path, 'JSON nested too deeply');
    if (typeof x === 'string') { if (x.length > LIMITS.string) throw new ValidationError(path, 'string too long'); return; }
    if (typeof x === 'number') { if (!Number.isFinite(x)) throw new ValidationError(path, 'number out of range'); return; }
    if (x === null || typeof x !== 'object') return;
    if (Array.isArray(x)) { x.forEach((e, i) => walk(e, d + 1, `${path}[${i}]`)); return; }
    for (const k of Object.keys(x)) {
      if (FORBIDDEN_KEYS.has(k)) throw new ValidationError(path, `forbidden key '${k}'`);
      if (k.length > LIMITS.key) throw new ValidationError(path, 'key too long');
      walk((x as Record<string, unknown>)[k], d + 1, `${path}.${k}`);
    }
  };
  walk(v, 0, 'body');
  return v;
}

const isPlain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;

/** Returns a NEW value containing only declared fields (never the caller's object). Throws ValidationError. */
export function check<T = any>(s: Schema, v: unknown, field = 'body'): T {
  switch (s.t) {
    case 'string':
      if (typeof v !== 'string') throw new ValidationError(field, 'must be a string');
      if (v.length < (s.min ?? 0) || v.length > s.max) throw new ValidationError(field, `length must be ${s.min ?? 0}-${s.max}`);
      if (s.re && !s.re.test(v)) throw new ValidationError(field, 'invalid format');
      if (s.enum && !s.enum.includes(v)) throw new ValidationError(field, `must be one of ${s.enum.join(', ')}`);
      if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(v)) throw new ValidationError(field, 'control characters are not allowed');
      return v as T;
    case 'int':
      if (typeof v !== 'number' || !Number.isSafeInteger(v)) throw new ValidationError(field, 'must be an integer');
      if ((s.min !== undefined && v < s.min) || (s.max !== undefined && v > s.max)) throw new ValidationError(field, 'out of range');
      return v as T;
    case 'number':
      if (typeof v !== 'number' || !Number.isFinite(v)) throw new ValidationError(field, 'must be a finite number');
      if ((s.min !== undefined && v < s.min) || (s.max !== undefined && v > s.max)) throw new ValidationError(field, 'out of range');
      return v as T;
    case 'bool':
      if (typeof v !== 'boolean') throw new ValidationError(field, 'must be a boolean');
      return v as T;
    case 'array':
      if (!Array.isArray(v)) throw new ValidationError(field, 'must be an array');
      if (v.length > s.max) throw new ValidationError(field, `at most ${s.max} items`);
      return v.map((e, i) => check(s.items, e, `${field}[${i}]`)) as T;
    case 'object': {
      if (!isPlain(v)) throw new ValidationError(field, 'must be an object');
      for (const k of Object.keys(v)) if (!(k in s.props)) throw new ValidationError(`${field}.${k}`, 'unexpected field');
      const out: Record<string, unknown> = {};
      for (const k of s.required ?? []) if (v[k] === undefined) throw new ValidationError(`${field}.${k}`, 'required');
      for (const [k, sub] of Object.entries(s.props)) if (v[k] !== undefined) out[k] = check(sub, v[k], `${field}.${k}`);
      return out as T;
    }
    case 'json-object':
      if (!isPlain(v)) throw new ValidationError(field, 'must be an object');
      return structuredClone(v) as T;
    case 'json-array':
      if (!Array.isArray(v)) throw new ValidationError(field, 'must be an array');
      return structuredClone(v) as T;
  }
}

/* ---- identifiers (formats produced by the engine) ---- */
export const RE = {
  name: /^[A-Za-z0-9][A-Za-z0-9_.@-]{0,63}$/,                // org ids, user ids
  agent: /^agt_[0-9a-f]{12}$/, approval: /^apr_[0-9a-f]{16}$/, execution: /^jti_[0-9a-f]{24}$/, gap: /^gap_[0-9a-f]{16}$/, session: /^ses_[0-9a-f]{16}$/, token: /^tok_[0-9a-f]{18}$/,
  tool: /^[A-Za-z][A-Za-z0-9_.-]{0,79}$/, idem: /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,199}$/,
};
export const S = {
  id: (re: RegExp): Schema => ({ t: 'string', min: 1, max: 80, re }),
  text: (max: number, min = 0): Schema => ({ t: 'string', min, max }),
};

/** Query string -> plain object; duplicates and unknown parameters are rejected. */
export function checkQuery(params: URLSearchParams, allowed: Record<string, Schema>): Record<string, any> {
  const out: Record<string, any> = {}; const seen = new Set<string>();
  for (const [k, raw] of params) {
    if (!(k in allowed)) throw new ValidationError(`query.${k}`, 'unexpected parameter');
    if (seen.has(k)) throw new ValidationError(`query.${k}`, 'duplicate parameter'); seen.add(k);
    const s = allowed[k];
    let v: unknown = raw;
    if (s.t === 'int') { if (!/^-?\d{1,16}$/.test(raw)) throw new ValidationError(`query.${k}`, 'must be an integer'); v = Number(raw); }
    out[k] = check(s, v, `query.${k}`);
  }
  return out;
}

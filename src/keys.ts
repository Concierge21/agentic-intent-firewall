import { AifError } from './types.ts';

/**
 * THE signing-key rule (Batch 2.1, defect D-3). Used by `new Firewall()` AND by the CLI's `loadSigningKey()`, so the
 * library and the operations tooling can never disagree about which keys are acceptable.
 *  - at least 32 characters (string) or 32 bytes (Buffer)
 *  - not an obvious placeholder: contains change-me / placeholder / replace-me / your-key / example-key / ..., or consists
 *    only of words like "secret", "password", "test", "aif" (optionally followed by digits)
 * It cannot measure entropy: a 32-character key you typed yourself is accepted. Generate keys with `openssl rand -base64 48`.
 */
export const MIN_SIGNING_KEY_LENGTH = 32;
const PLACEHOLDER = /(change[-_ ]?me|placeholder|replace[-_ ]?me|your[-_ ]?(secret|signing[-_ ]?)?key|insert[-_ ]?(your[-_ ]?)?key|example[-_ ]?key|default[-_ ]?key|xxxxxxxx)/i;
const ONLY_WORDS = /^(?:(?:secret|password|passwd|test|example|default|aif|key|changeme|admin)[-_ .]?)+[0-9]*$/i;

export function signingKeyProblem(key: unknown): string | null {
  if (key === undefined || key === null || key === '') return 'a signing key is required; load it from a secret manager or AIF_SIGNING_KEY_FILE, never hardcode it';
  if (Buffer.isBuffer(key)) return key.length < MIN_SIGNING_KEY_LENGTH ? `signing key must be at least ${MIN_SIGNING_KEY_LENGTH} bytes (got ${key.length})` : null;
  if (typeof key !== 'string') return 'signing key must be a string or a Buffer';
  if (key.length < MIN_SIGNING_KEY_LENGTH) return `signing key must be at least ${MIN_SIGNING_KEY_LENGTH} characters (got ${key.length}); generate one with: openssl rand -base64 48`;
  if (PLACEHOLDER.test(key) || ONLY_WORDS.test(key)) return 'signing key looks like a placeholder; refusing it';
  return null;
}
/** Throws AifError('CONFIG') when the key is not acceptable. */
export function validateSigningKey(key: unknown): void { const p = signingKeyProblem(key); if (p) throw new AifError('CONFIG', p); }

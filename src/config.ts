import fs from 'node:fs';
import { signingKeyProblem } from './keys.ts';
import { modeTooOpen } from './platform.ts';

/** Loads the signing key from AIF_SIGNING_KEY_FILE (preferred; must not be group/world readable) or AIF_SIGNING_KEY. Refuses weak or placeholder keys. */
export function loadSigningKey(env: Record<string, string | undefined> = process.env): string {
  let key: string | undefined;
  if (env.AIF_SIGNING_KEY_FILE) {
    const st = fs.statSync(env.AIF_SIGNING_KEY_FILE);
    if (modeTooOpen(st.mode, 0o077)) throw new Error(`${env.AIF_SIGNING_KEY_FILE} is accessible by group/others; chmod 600 it`);
    key = fs.readFileSync(env.AIF_SIGNING_KEY_FILE, 'utf8').trim();
  } else key = env.AIF_SIGNING_KEY?.trim();
  if (!key) throw new Error('no signing key: set AIF_SIGNING_KEY_FILE (preferred) or AIF_SIGNING_KEY');
  const problem = signingKeyProblem(key);              // the SAME rule as new Firewall() (src/keys.ts)
  if (problem) throw new Error(problem);
  return key;
}

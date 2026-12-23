/** Runs the UNCHANGED audit lab of 2026-12-23 against AIF with findings AUD-3 to AUD-6 and AUD-8 repaired. Loaded with --import; it redirects one import, the engine, to firewall.ts. */
import { registerHooks } from 'node:module';
const engine = new URL('./firewall.ts', import.meta.url).href;
registerHooks({ resolve(s, c, next) { return c.parentURL?.endsWith('/audit/2026-12-23/lab/aif.ts') && s.endsWith('/src/index.ts') ? { url: engine, shortCircuit: true } : next(s, c); } });

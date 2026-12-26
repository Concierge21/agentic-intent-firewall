/** As in the execution-boundary audit, with this folder's firewall.ts for the owner's part. The 60 cases are unchanged. */
import { registerHooks } from 'node:module';
await import('../2026-12-23-short-lived-credentials/lab.ts'); const engine = new URL('./firewall.ts', import.meta.url).href;
registerHooks({ resolve(s, c, next) { return c.parentURL?.endsWith('/audit/2026-12-23/lab/aif.ts') && s.endsWith('/src/index.ts') ? { url: engine, shortCircuit: true } : next(s, c); } });

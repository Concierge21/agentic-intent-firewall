/**
 * Runs the UNCHANGED audit lab of 2026-12-23 with every HTTP connector and the hostile connector behind the connector host. Loaded
 * with --import; it only redirects the two imports in lab/aif.ts that create connectors. Usage: rerun.sh
 */
import { registerHooks } from 'node:module';
const adapters = new URL('./adapters.ts', import.meta.url).href;
registerHooks({ resolve(s, c, next) { return c.parentURL?.endsWith('/audit/2026-12-23/lab/aif.ts') && (s.endsWith('/src/http-adapter.ts') || s === './hostile-connector.ts') ? { url: adapters, shortCircuit: true } : next(s, c); } });

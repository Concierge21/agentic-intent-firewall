/**
 * Runs the UNCHANGED audit lab of 2026-12-23 against AIF with default-deny isolation. The lab's test program plays the agents itself, under AIF's own
 * account: exactly what is refused now. So there are two runs (rerun.sh):
 *   AIF_LAB=default    nothing is changed: every agent action must be refused, the legitimate ones too;
 *   AIF_LAB=exception  the development exception for the lab's agents, so that the other rules can be measured as before.
 * Loaded with --import. It redirects one import of lab/aif.ts, the engine, to firewall.ts.
 */
import { registerHooks } from 'node:module';
const engine = new URL('./firewall.ts', import.meta.url).href;
registerHooks({ resolve(s, c, next) { return c.parentURL?.endsWith('/audit/2026-12-23/lab/aif.ts') && s.endsWith('/src/index.ts') ? { url: engine, shortCircuit: true } : next(s, c); } });

/** The Host Manager hands <home>/host/connectors.json to the engine; an unsafe file keeps the engine from running. */
import { test, after } from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import path from 'node:path';
import { World, until } from './world.ts'; import { pathsFor } from '../../src/host/config.ts';
const w = new World(); after(() => w.end());
test('connectors on the host: a valid file runs, an unsafe one stops the engine and says why', async () => {
  const p = pathsFor(w.home); await w.setup(); await w.h.shutdown('test'); const cred = path.join(w.home, 'secrets', 'pay.token'); fs.writeFileSync(cred, 'x'.repeat(24), { mode: 0o600 });
  const put = (origin: string) => fs.writeFileSync(p.connectors, JSON.stringify({ connectors: [{ name: 'pay', type: 'http', origin, credential: { file: cred }, tools: { t: { requests: { send: { method: 'POST', path: '/t' } } } } }] }), { mode: 0o600 });
  put('https://api.pay.example'); await w.start(); await w.ready(); await w.h.shutdown('test');
  put('http://api.pay.example'); await w.start(); await until(() => /must use https/.test((w.h as any).backend.detail), 20_000); assert.notEqual((w.h as any).backend.state, 'healthy');
});

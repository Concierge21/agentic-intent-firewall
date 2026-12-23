/** The Host Manager hands <home>/host/connectors.json to the engine; an unsafe file keeps the engine from running. */
import { test, after } from 'node:test'; import assert from 'node:assert/strict'; import fs from 'node:fs'; import path from 'node:path';
import { World, until } from './world.ts'; import { parseConfig, pathsFor } from '../../src/host/config.ts'; import { EngineClient } from '../../src/owner/client.ts';
const w = new World(); after(() => w.end());
test('connectors on the host: a valid file runs, an unsafe one stops the engine and says why', async () => {
  const p = pathsFor(w.home); await w.setup(); await w.h.shutdown('test'); const cred = path.join(w.home, 'secrets', 'pay.token'); fs.writeFileSync(cred, 'x'.repeat(24), { mode: 0o600 });
  const put = (origin: string) => fs.writeFileSync(p.connectors, JSON.stringify({ connectors: [{ name: 'pay', type: 'http', origin, credential: { file: cred }, tools: { t: { requests: { send: { method: 'POST', path: '/t' } } } } }] }), { mode: 0o600 });
  put('https://api.pay.example'); await w.start(); await w.ready(); await w.h.shutdown('test');
  put('http://api.pay.example'); await w.start(); await until(() => /must use https/.test((w.h as any).backend.detail), 20_000); assert.notEqual((w.h as any).backend.state, 'healthy');
});
const strict = new World({ remoteAgents: ['203.0.113.7'] }); after(() => strict.end());
test('agents on the host: the engine socket is there for agent rooms, and the list of remote agents reaches the engine', { skip: process.platform === 'linux' ? false : 'agent rooms need Linux' }, async () => {
  await strict.setup(); const p = pathsFor(strict.home); const room = new EngineClient(p.at('engine.sock')); const { secret } = await room.places(); await room.close(); assert.ok(secret.includes(path.dirname(p.signingKey)) || secret.includes(p.signingKey)); assert.ok(secret.includes(p.anchors));
  assert.throws(() => parseConfig({ remoteAgents: ['127.0.0.1'] }), /this computer/); assert.deepEqual(parseConfig({ requireAgentIsolation: false }), parseConfig({}), 'the old setting cannot switch the rule off'); const env = fs.readFileSync(`/proc/${(strict.h as any).backend.pid}/environ`, 'utf8'); assert.match(env, /AIF_REMOTE_AGENTS=203\.0\.113\.7/);
  assert.match((strict.h as any).status().agents, /verified agent room, and from 1 listed/); await strict.h.shutdown('test'); const until1 = new Date(Date.now() + 3_600_000).toISOString();
  fs.writeFileSync(p.at('development-exception.json'), JSON.stringify({ agents: ['agt_0123456789abcdef'], until: until1, reason: 'testing the visible warning' }), { mode: 0o600 }); await strict.start(); await strict.ready();
  const s = (strict.h as any).status(); assert.match(s.agents, /WEAKENED/); assert.equal(s.integrations[0].state, 'weakened'); assert.match(fs.readFileSync(p.at('recovery.log'), 'utf8'), /WEAKENED/);
});

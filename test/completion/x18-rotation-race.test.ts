// X18 (open since Session 3): the agent's credential state changes AFTER execute()'s pre-check and BEFORE the transaction that
// consumes the token. Only the re-check inside that transaction can notice it. The pause is placed exactly there, by wrapping
// the backend's txDurable: the first durable step of execute() IS the consuming transaction.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { world } from '../helpers.ts';
import { createMemoryBackend } from '../../src/backend.ts';
import { SECRET } from '../helpers.ts';

type World = ReturnType<typeof world>;
async function race(between: (w: World) => void) {
  const backend = createMemoryBackend(SECRET); let armed: (() => void) | undefined; let fired = 0;
  const original = backend.txDurable.bind(backend);
  (backend as any).txDurable = (fn: () => unknown) => { if (armed) { const f = armed; armed = undefined; fired++; f(); } return original(fn as any); };
  const w = world({ fw: { backend } }); const s = w.session(); const args = { customer_id: 7, amount: 5 };
  const a = await w.fw.authorize({ apiKey: w.apiKey, sessionId: s.id, tool: 'issue_refund', args, requestId: 'rq-x18-race', idempotencyKey: 'x18' });
  assert.equal(a.status, 'AUTHORIZED');
  armed = () => between(w);
  const r = await w.fw.execute(a.execToken!, args);
  assert.equal(fired, 1, 'the interleaving happened');
  return { w, r, events: w.fw.audit.query('orgA', { type: 'exec.rejected' }) as any[] };
}

test('control: with nothing in between, the same authorization executes once', async () => {
  const { w, r } = await race(() => {}); assert.equal(r.status, 'EXECUTED'); assert.equal(w.pay.calls.length, 1);
});
test('X18: the agent key is rotated between the pre-check and the start: refused, nothing is sent', async () => {
  const { w, r } = await race((x) => { x.fw.rotateAgentKey(x.A.admin, 'orgA', x.agentId); });
  assert.equal(r.status, 'DENIED'); assert.equal(r.findings[0]?.code, 'TOKEN_REVOKED'); assert.match(r.reasons.join(' '), /changed since authorization/, 'refused by the inner check, not the outer one');
  assert.equal(w.pay.calls.length, 0);
});
test('X18: the same for a suspension of the agent', async () => {
  const { w, r } = await race((x) => { x.fw.suspendAgent(x.A.admin, 'orgA', x.agentId, 'race'); });
  assert.equal(r.status, 'DENIED'); assert.equal(w.pay.calls.length, 0);
});
test('X18: and for the organization kill switch', async () => {
  const { w, r } = await race((x) => { x.fw.setKillSwitch(x.A.admin, 'orgA', true); });
  assert.equal(r.status, 'DENIED'); assert.equal(w.pay.calls.length, 0);
});

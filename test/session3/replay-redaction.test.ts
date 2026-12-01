// Session 3, defect D-S3-2: a stored-outcome replay must never reveal what the first delivery redacted.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { SimulatedAdapter } from '../../src/index.ts';
import { world } from '../helpers.ts';

test('D-S3-2: an identical retry (stored-outcome replay) is redacted exactly like the first delivery, including org terms', async () => {
  const w = world();
  w.fw.registerAdapter(new SimulatedAdapter('crm', { bulk_update: () => ({ updated: 1, note: 'Codename Nightingale ships Friday', contact: 'ssn 219-09-9999' }) }));
  w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'approve', piiOutbound: 'block', terms: ['Nightingale'] }, 0);
  const s = w.session();
  const req = { apiKey: w.apiKey, sessionId: s.id, tool: 'bulk_update', args: { ids: [1] }, requestId: 'rq-replay-redact' };
  const first = await w.fw.submit(req);
  assert.equal(first.status, 'EXECUTED');
  const replay = await w.fw.submit(req);
  assert.match(replay.reasons.join(' '), /REQUEST_REPLAYED/);
  const a = JSON.stringify(first.result), b = JSON.stringify(replay.result);
  assert.ok(!a.includes('Nightingale') && !a.includes('219-09-9999'), 'first delivery is redacted');
  assert.ok(!b.includes('Nightingale'), 'the replay must not reveal the org term the first delivery hid');
  assert.ok(!b.includes('219-09-9999'), 'the replay must not reveal PII');
  assert.equal(b, a, 'the replay delivers exactly what the first delivery delivered');
  // a term added AFTER the first delivery is also applied to later replays
  w.fw.setDlpPolicy(w.A.admin, 'orgA', { piiInWrites: 'approve', piiOutbound: 'block', terms: ['Nightingale', 'Friday'] }, 1);
  assert.ok(!JSON.stringify((await w.fw.submit(req)).result).includes('Friday'));
});

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { scanValue } from '../../src/dlp.ts';
import { world } from '../helpers.ts';

test('millisecond timestamps are not card numbers', () => {
  for (let i = 0; i < 2000; i++) assert.equal(scanValue({ at: String(1_797_930_000_000 + i), n: 1_797_930_000_000 + i }).hasPii, false);
});
test('real card shapes are still found: 13, 15 and 16 digits, spaced, and next to a timestamp', () => {
  for (const c of ['4' + '2'.repeat(12), ['3782', '822463', '10005'].join(''), '4' + '111 1'.repeat(3) + '111', String(1_797_930_000_000) + ' 4' + '1'.repeat(15)]) assert.notEqual(scanValue({ note: c }).counts.CREDIT_CARD ?? 0, 0, 'a card shape was missed');
});
test('a write with a timestamp runs; the same write with a card number is held', async () => {
  const w = world(); const s = w.session(); let ts = 1_797_930_000_000; const sum = (n: number) => { const d = String(n); let t = 0; for (let i = 0; i < d.length; i++) { let x = Number(d[d.length - 1 - i]); if (i % 2) { x *= 2; if (x > 9) x -= 9; } t += x; } return t % 10; }; while (sum(ts)) ts++;
  assert.equal((await w.call(s.id, 'bulk_update', { ids: [String(ts)] })).status, 'EXECUTED');
  const held = await w.call(s.id, 'bulk_update', { ids: ['4' + '1'.repeat(15)] }); assert.notEqual(held.status, 'EXECUTED'); assert.ok(held.findings.some((f) => f.code === 'DLP_PII_WRITE'));
});

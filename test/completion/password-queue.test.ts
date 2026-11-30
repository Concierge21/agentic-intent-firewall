/**
 * Completion C8 (QR-NEW-2 / R17 remediation §A): the password hashing deadline covers queueing.
 * P3b  queued callers are refused no later than their own deadline (+ slack), measured, behind a hostile in-flight derivation
 * P3c  a caller whose deadline passed while queued does not cause a healthy worker to be terminated
 * These tests were run against the unmodified 7.4 file as well (evidence/password-queue-*.log) before the fix was judged.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PasswordHasher } from '../../src/auth/password.ts';

const WEAK = { params: { m: 256, t: 1, p: 1 }, allowWeakForTests: true };
// within the parse bounds, ~10+ s to derive on this hardware: it can only end by the deadline
const HOSTILE = '$argon2id$v=19$m=65536,t=10,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g';
const D = 1500;
const SLACK = Number(process.env.AIF_P3B_SLACK_MS ?? 400);

test('P3b: every queued derivation is refused within [own deadline, own deadline + slack], behind a hostile in-flight call', async () => {
  const h = new PasswordHasher({ ...WEAK, timeoutMs: D, threads: 1, maxQueue: 2 });
  try {
    await h.hash('warm-up-password-1');                                  // the worker exists before timing starts
    const t0 = Date.now();
    const timed = (p: Promise<unknown>) => p.then(() => ({ ok: true, at: Date.now() - t0 }), (e) => ({ ok: false, code: e.code, at: Date.now() - t0 }));
    const r1 = timed(h.verify('pw-one-1234567', HOSTILE));
    const r2 = timed(h.verify('pw-two-1234567', HOSTILE));              // queued at ~0, deadline ~D
    await new Promise((r) => setTimeout(r, D / 2));
    const r3 = timed(h.verify('pw-three-123456', HOSTILE));             // queued at ~D/2, deadline ~1.5 D
    const [a, b, c] = await Promise.all([r1, r2, r3]);
    console.log(`# P3b measured refusal times (ms): in-flight=${a.at} queued@0=${b.at} queued@D/2=${c.at} (D=${D}, slack=${SLACK})`);
    for (const r of [a, b, c]) assert.equal(r.ok, false);
    assert.ok(b.at >= D - 50 && b.at <= D + SLACK, `queued@0 refused at ${b.at} ms; expected within [${D}, ${D + SLACK}]`);
    assert.ok(c.at >= 1.5 * D - 50 && c.at <= 1.5 * D + SLACK, `queued@D/2 refused at ${c.at} ms; expected within [${1.5 * D}, ${1.5 * D + SLACK}]`);
  } finally { await h.close(); }
});

test('P3c: a caller whose deadline passed while queued is refused without terminating a healthy worker', async () => {
  const h = new PasswordHasher({ ...WEAK, timeoutMs: 300, threads: 1, maxQueue: 4 });
  try {
    await h.hash('warm-up-password-2');
    let exits = 0;
    const w0: any = (h as any).workers[0]; w0.on('exit', () => { exits++; });
    // occupy the only worker with honest work long enough (just under the deadline) that a queued caller expires
    const slow = new PasswordHasher({ params: { m: 4096, t: 3, p: 1 }, allowWeakForTests: true });
    const stored = await slow.hash('slow-password-123'); await slow.close();
    const busy = h.verify('slow-password-123', stored);                  // may finish or hit the 300 ms deadline
    const queued = h.verify('queued-password-1', stored).catch((e) => e);
    await Promise.allSettled([busy]); const q = await queued;
    // the queued call must not have been handed the worker merely to have that worker killed with a 1 ms timer
    if (q instanceof Error) assert.equal((q as any).code, 'KDF_FAILED');
    const after = await h.hash('after-password-123').then(() => 'ok', (e) => e.code);
    assert.equal(after, 'ok', 'the pool still serves');
    console.log(`# P3c worker exits observed: ${exits}; stats=${JSON.stringify(h.stats)}`);
    assert.ok(exits <= 1, `at most the in-flight call's own deadline may terminate a worker; saw ${exits}`);
  } finally { await h.close(); }
});

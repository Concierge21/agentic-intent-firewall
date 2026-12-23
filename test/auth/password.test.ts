/**
 * Batch 3: Argon2id password hashing (src/auth/password.ts + src/auth/kdf-worker.ts, @noble/hashes 2.4.0 argon2idAsync).
 * Known-answer tests against the RFC 9106 vector and the reference C implementation, explicit parameters, no fallback,
 * bounded resources (queue, timeout, stored-parameter bounds) and a responsive event loop while hashing.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { argon2id, argon2idAsync } from '@noble/hashes/argon2.js';
import { OWASP_MIN, PasswordHasher, checkKdfParams, parsePhc, passwordProblem } from '../../src/auth/password.ts';

const WEAK = { params: { m: 256, t: 1, p: 1 }, allowWeakForTests: true };

test('the installed @noble/hashes 2.4.0 computes the RFC 9106 Argon2id test vector (sync and async variants)', async () => {
  const pkg = JSON.parse(await (await import('node:fs/promises')).readFile(new URL('../../node_modules/@noble/hashes/package.json', import.meta.url), 'utf8'));
  assert.equal(pkg.version, '2.4.0', 'the pinned version is the installed version');
  const o = { t: 3, m: 32, p: 4, dkLen: 32, key: new Uint8Array(8).fill(3), personalization: new Uint8Array(12).fill(4) };
  const expected = '0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659';                 // RFC 9106 section 5.3
  assert.equal(Buffer.from(argon2id(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), o)).toString('hex'), expected);
  assert.equal(Buffer.from(await argon2idAsync(new Uint8Array(32).fill(1), new Uint8Array(16).fill(2), o)).toString('hex'), expected);
});

test('the worker pool computes REAL Argon2id at the production parameters (known answer from the reference C implementation)', async () => {
  // hash of 'pässwörd-✓' with salt '0123456789abcdef', m=19456 t=2 p=1, 32 bytes, computed with argon2 (node-argon2 0.44, reference C code)
  const ref = '$argon2id$v=19$m=19456,t=2,p=1$' + Buffer.from('0123456789abcdef').toString('base64').replace(/=+$/, '') + '$' + Buffer.from('34a592fe95e6a85554647662ed15c5194862395e398721756e10c459f7181fde', 'hex').toString('base64').replace(/=+$/, '');
  const h = new PasswordHasher();
  try {
    assert.equal(await h.verify('pässwörd-✓', ref), true);
    assert.equal(await h.verify('pässwörd-x', ref), false);
    assert.equal(await h.verify('pässwörd-✓', ref.replace('m=19456', 'm=19457')), false, 'the stored parameters are what is computed');
  } finally { await h.close(); }
});

test('hash(): explicit parameters m=19456 KiB, t=2, p=1, 16-byte random salt, 32-byte output, standard PHC string; never the plaintext', async () => {
  const h = new PasswordHasher(); assert.deepEqual(h.params, OWASP_MIN); assert.deepEqual(OWASP_MIN, { m: 19456, t: 2, p: 1 });
  try {
    const pw = 'correct horse battery staple';
    const a = await h.hash(pw), b = await h.hash(pw);
    for (const s of [a, b]) {
      assert.match(s, /^\$argon2id\$v=19\$m=19456,t=2,p=1\$[A-Za-z0-9+/]{22}\$[A-Za-z0-9+/]{43}$/);
      const ph = parsePhc(s)!; assert.equal(ph.salt.length, 16); assert.equal(ph.hash.length, 32);
      assert.ok(!s.includes(pw) && !s.includes(Buffer.from(pw).toString('base64').slice(0, 12)));
    }
    assert.notEqual(a, b, 'a fresh salt per hash');
    assert.equal(await h.verify(pw, a), true); assert.equal(await h.verify(pw + ' ', a), false); assert.equal(await h.verify('', a), false);
    assert.equal(h.needsRehash(a), false); assert.equal(h.needsRehash(a.replace('t=2', 't=3')), true);
  } finally { await h.close(); }
});

test('no weaker method is ever accepted or produced: parameter floor, other algorithms refused, stored-parameter bounds', async () => {
  assert.throws(() => new PasswordHasher({ params: { m: 4096, t: 2, p: 1 } }), /below the minimum/);
  assert.throws(() => new PasswordHasher({ params: { m: 19456, t: 1, p: 1 } }), /below the minimum/);
  assert.throws(() => checkKdfParams({ m: 1 << 20, t: 2, p: 1 }, true), /invalid/, 'memory above the 64 MiB bound');
  assert.throws(() => checkKdfParams({ m: 19456, t: 2, p: 0 }, true), /invalid/);
  const h = new PasswordHasher(WEAK);
  try {
    await h.warm();                                                    // the dummy hash used for refusals is prepared once
    for (const bad of ['plaintext-password', '$2b$12$abcdefghijklmnopqrstuuJ0k9E1fXz2pQ7d3hG0yC5bR6m8vN4sK2', '$argon2i$v=19$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g',
      '$argon2id$v=16$m=256,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g', '$argon2id$v=19$m=999999,t=1,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g', '$scrypt$ln=16,r=8,p=1$c2FsdA$aGFzaA']) {
      assert.equal(parsePhc(bad), null, bad.slice(0, 12));
      const before = h.stats.derived;
      assert.equal(await h.verify('plaintext-password', bad), false, 'refused, never compared as plaintext');
      assert.equal(h.stats.derived, before + 1, 'and the same work was done (no timing shortcut)');
    }
  } finally { await h.close(); }
});

test('resource bounds: concurrent work is capped, excess is refused at once with BUSY, the queue drains, nothing is lost', async () => {
  const h = new PasswordHasher({ threads: 1, maxQueue: 1 });           // production parameters
  try {
    const rs = await Promise.allSettled(Array.from({ length: 6 }, (_, i) => h.hash('long-enough-password-' + i)));
    const ok = rs.filter((r) => r.status === 'fulfilled').length, busy = rs.filter((r) => r.status === 'rejected' && (r.reason as any).code === 'BUSY').length;
    assert.deepEqual([ok, busy], [2, 4]); assert.equal(h.stats.refusedBusy, 4); assert.equal(h.stats.peakInFlight, 1);
    assert.equal(h.running, 0); assert.equal(h.queued, 0);
    assert.ok((await h.hash('after-the-burst-1')).startsWith('$argon2id$'), 'the pool keeps working');
  } finally { await h.close(); }
});

test('a derivation that exceeds its deadline fails closed (worker terminated and replaced); a hostile stored cost cannot hang a login', async () => {
  const h = new PasswordHasher({ ...WEAK, timeoutMs: 1000, threads: 1 });
  try {
    const hostile = '$argon2id$v=19$m=65536,t=10,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g';   // within the parse bounds, but ~10+ s here
    const t0 = Date.now();
    await assert.rejects(h.verify('whatever-password', hostile), (e: any) => e.code === 'KDF_FAILED');
    assert.ok(Date.now() - t0 < 3000, 'refused near the deadline'); assert.equal(h.stats.timedOut, 1);
    const good = await h.hash('a-good-password-1'); assert.equal(await h.verify('a-good-password-1', good), true, 'a fresh worker took over');
  } finally { await h.close(); }
});

test('a closed hasher refuses (fails closed) instead of falling back to anything else', async () => {
  const h = new PasswordHasher(WEAK); const s = await h.hash('a-good-password-1'); await h.close();
  await assert.rejects(h.verify('a-good-password-1', s), (e: any) => e.code === 'UNAVAILABLE');
  await assert.rejects(h.hash('a-good-password-1'), (e: any) => e.code === 'UNAVAILABLE');
});

test('the event loop stays responsive while production-cost hashes run (they run in worker threads)', async () => {
  const h = new PasswordHasher({ maxQueue: 16 });
  try {
    await h.warm();
    let maxLag = 0, last = performance.now();
    const iv = setInterval(() => { const n = performance.now(); maxLag = Math.max(maxLag, n - last - 5); last = n; }, 5);
    const t0 = performance.now();
    await Promise.all(Array.from({ length: 8 }, (_, i) => h.verify('password-number-' + i, '$argon2id$v=19$m=19456,t=2,p=1$c2FsdHNhbHRzYWx0$aGFzaGhhc2hoYXNoaGFzaGhhc2g')));
    clearInterval(iv); const total = performance.now() - t0;
    assert.ok(maxLag < 100, `max event-loop lag ${maxLag.toFixed(1)} ms while 8 production hashes ran for ${total.toFixed(0)} ms`);
  } finally { await h.close(); }
});

test('password rules for new passwords', () => {
  assert.equal(passwordProblem('short'), 'password must be at least 12 characters');
  assert.match(passwordProblem('x'.repeat(257))!, /at most/); assert.equal(passwordProblem('漢字'.repeat(128)), null, '256 characters (768 bytes) is allowed');
  assert.match(passwordProblem('aaaaaaaaaaaaaaaa')!, /repeated/); assert.match(passwordProblem('my-adminA-password', 'adminA')!, /user id/);
  assert.equal(passwordProblem('a perfectly fine passphrase'), null); assert.equal(passwordProblem(12345678901234 as any), 'password must be a string');
});

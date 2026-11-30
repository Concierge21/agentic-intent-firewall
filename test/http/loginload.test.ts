/**
 * Batch 3: password-hashing resource exhaustion, with PRODUCTION Argon2id parameters (m=19456, t=2, p=1). Abusive concurrent
 * logins must be refused or deferred safely (503 BUSY / 429), never crash or stall the server, never authenticate anybody
 * wrongly, never reveal whether an account exists, and never let one tenant's attack lock another tenant's accounts.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { PW, apiWorld } from './harness.ts';

const strip = (r: any) => JSON.stringify({ s: r.status, e: r.json?.error, ra: r.headers['retry-after'] });

test('login flood (90 concurrent: valid, wrong, unknown and cross-tenant) with production Argon2id: bounded work, no 5xx other than 503 BUSY, nobody wrongly authenticated, the server stays responsive', async (t) => {
  const w = await apiWorld({ backend: 'sqlite', hasher: { maxQueue: 8 }, auth: { throttle: { perAccount: 5, perSource: 100_000, windowMs: 900_000 } } });
  try {
    const kinds = ['valid', 'wrong', 'unknown', 'crossTenant'] as const;
    const reqs = Array.from({ length: 90 }, (_, i) => {
      const k = kinds[i % 4];
      const body = k === 'valid' ? { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } : k === 'wrong' ? { orgId: 'orgA', userId: 'analystA', password: 'wrong-pass-' + i }
        : k === 'unknown' ? { orgId: 'orgA', userId: 'ghost' + i, password: 'some-password-' + i } : { orgId: 'orgA', userId: 'adminB', password: PW.adminB };
      return { k, body };
    });
    const healthMs: number[] = []; let flooding = true;
    const probe = (async () => { while (flooding) { const t0 = performance.now(); const h = await w.req('GET', '/v1/health'); healthMs.push(performance.now() - t0); assert.equal(h.status, 200); await new Promise((r) => setTimeout(r, 20)); } })();
    const t0 = performance.now();
    const rs = await Promise.all(reqs.map((q) => w.req('POST', '/v1/auth/login', { body: q.body }).then((r) => ({ ...q, r }))));
    const total = performance.now() - t0; flooding = false; await probe;
    const hist: Record<string, number> = {}; for (const x of rs) { const key = `${x.k}:${x.r.status}`; hist[key] = (hist[key] ?? 0) + 1; }
    healthMs.sort((a, b) => a - b);
    t.diagnostic(`flood: ${rs.length} logins in ${total.toFixed(0)} ms; statuses ${JSON.stringify(hist)}; hasher ${JSON.stringify(w.hasher.stats)}; health probes n=${healthMs.length} p50=${healthMs[Math.floor(healthMs.length / 2)]?.toFixed(1)} max=${healthMs.at(-1)?.toFixed(1)} ms`);
    assert.ok(rs.every((x) => [200, 401, 429, 503].includes(x.r.status)), JSON.stringify(hist));
    assert.ok(rs.filter((x) => x.r.status === 200).every((x) => x.k === 'valid'), 'only the correct password of the right tenant ever authenticated');
    assert.ok(rs.filter((x) => x.k === 'crossTenant').every((x) => x.r.status !== 200), 'tenant isolation holds under load');
    assert.ok(rs.some((x) => x.r.status === 503), 'excess work was refused, not queued without bound');
    assert.ok(w.hasher.stats.peakInFlight <= 3, `bounded concurrency (peak ${w.hasher.stats.peakInFlight})`);
    assert.ok(w.hasher.stats.derived <= rs.length + 2, 'no more Argon2 work than requests');
    const busy = new Set(rs.filter((x) => x.r.status === 503).map((x) => strip(x.r))); assert.equal(busy.size, 1, 'one uniform BUSY answer whatever the account');
    const fails = new Set(rs.filter((x) => x.r.status === 401).map((x) => strip(x.r))); assert.ok(fails.size <= 1, 'one uniform failure answer');
    assert.ok(healthMs.length >= 3 && healthMs.at(-1)! < 1500, `the API stayed responsive (max health latency ${healthMs.at(-1)?.toFixed(0)} ms)`);
    const after = await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'approverA', password: PW.approverA } });
    assert.equal(after.status, 200, 'an untouched account logs in normally afterwards');
    const row = w.backend!.db.get<any>("SELECT attempts FROM auth_throttle WHERE scope='acct:orgA:analystA'");
    assert.ok(Number(row?.attempts ?? 0) <= 5, 'BUSY refusals were not charged against the account (refunded)');
  } finally { await w.close(); }
});

test('an attack on one tenant\'s account does not lock the same user name in another tenant, nor other accounts; the attacked account locks after exactly 5 real verifications', async () => {
  const w = await apiWorld({ backend: 'sqlite', hasher: { maxQueue: 32 }, auth: { throttle: { perAccount: 5, perSource: 100_000, windowMs: 900_000 } } });
  try {
    const d0 = w.hasher.stats.derived;
    const rs = await Promise.all(Array.from({ length: 24 }, (_, i) => w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'adminA', password: 'attack-' + i } })));
    const st = rs.map((r) => r.status);
    assert.equal(st.filter((s) => s === 401).length, 5, JSON.stringify(st)); assert.equal(st.filter((s) => s === 429).length, 19);
    assert.equal(w.hasher.stats.derived - d0, 5, 'only the 5 admitted attempts cost Argon2 work, even though all 24 arrived at once');
    assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'adminA', password: PW.adminA } })).status, 429, 'locked, even with the right password');
    assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgB', userId: 'adminB', password: PW.adminB } })).status, 200, 'other tenant unaffected');
    assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'superA', password: PW.superA } })).status, 200, 'other account unaffected');
  } finally { await w.close(); }
});

test('the login concurrency gate refuses before any database or Argon2 work, and a refused (BUSY) attempt is not counted as a failure', async () => {
  const w = await apiWorld({ backend: 'memory', hasher: { threads: 1, maxQueue: 0 } });
  try {
    const rs = await Promise.all(Array.from({ length: 10 }, () => w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } })));
    const ok = rs.filter((r) => r.status === 200).length, busy = rs.filter((r) => r.status === 503).length;
    assert.equal(ok + busy, 10); assert.ok(ok >= 1 && busy >= 1, `ok ${ok} busy ${busy}`);
    assert.ok(rs.filter((r) => r.status === 503).every((r) => r.json.error.code === 'BUSY' && Number(r.headers['retry-after']) >= 1));
    for (let i = 0; i < 3; i++) assert.equal((await w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: PW.auditorA } })).status, 200, 'not locked out by the BUSY refusals');
  } finally { await w.close(); }
});

test('library level (no HTTP gate in front): AdminAuth.login under hasher overload answers BUSY and REFUNDS the attempt, so overload never locks an account', async () => {
  const w = await apiWorld({ backend: 'sqlite', hasher: { threads: 1, maxQueue: 0 } });
  try {
    const rs = await Promise.all(Array.from({ length: 12 }, (_, i) => w.auth.login({ orgId: 'orgA', userId: 'auditorA', password: 'wrong-guess-' + i, source: '192.0.2.10' })));
    const busy = rs.filter((r) => !r.ok && r.code === 'BUSY').length, failed = rs.filter((r) => !r.ok && r.code === 'INVALID_CREDENTIALS').length;
    assert.ok(busy >= 1 && failed >= 1, `busy ${busy}, failed ${failed}`);
    const row = w.backend!.db.get<any>("SELECT attempts FROM auth_throttle WHERE scope='acct:orgA:auditorA'");
    assert.equal(Number(row.attempts), failed, 'only attempts that were really verified are charged');
    if (failed < 5) assert.equal((await w.auth.login({ orgId: 'orgA', userId: 'auditorA', password: PW.auditorA, source: '192.0.2.10' })).ok, true, 'not locked by the overload');
  } finally { await w.close(); }
});

test('the login concurrency gate itself caps how many logins are inside the authentication code at once (deterministic: counted, not timed)', async () => {
  const w = await apiWorld({ backend: 'memory', hasher: { threads: 1, maxQueue: 2 } });     // capacity 3
  try {
    const orig = w.auth.login.bind(w.auth); let inside = 0, peak = 0, calls = 0;
    (w.auth as any).login = async (p: any) => { inside++; calls++; peak = Math.max(peak, inside); try { return await orig(p); } finally { inside--; } };
    const rs = await Promise.all(Array.from({ length: 20 }, (_, i) => w.req('POST', '/v1/auth/login', { body: { orgId: 'orgA', userId: 'auditorA', password: 'gate-probe-' + i } })));
    assert.ok(peak <= 3, `at most 3 logins inside the authentication code at once (peak ${peak})`);
    assert.ok(calls < 20, `excess requests never entered it (${calls} of 20 did)`);
    assert.ok(rs.filter((r) => r.status === 503).every((r) => r.json.error.code === 'BUSY'));
  } finally { await w.close(); }
});

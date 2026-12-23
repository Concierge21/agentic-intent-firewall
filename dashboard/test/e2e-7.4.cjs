/**
 * Batch 7.4 end-to-end browser test (Chromium via Playwright): secure human approval workflows.
 * Real AIF API (dashboard/dev/demo-backend.ts: release code, simulated adapters, synthetic data, 45 s approval lifetime)
 * behind the dashboard server, plus a fixture whose decision endpoint misbehaves. Every outcome is checked against the
 * API independently, and every non-GET request the browser sends is counted. Synthetic accounts only.
 *   node dashboard/test/e2e-7.4.cjs <screenshot dir>
 */
const { chromium, devices } = require('playwright');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'); const path = require('node:path'); const os = require('node:os');
const ROOT = path.resolve(__dirname, '..', '..'); const SHOTS = process.argv[2] || path.join(os.tmpdir(), 'aif-shots-74'); fs.mkdirSync(SHOTS, { recursive: true });
const results = []; const ok = (n, c, x = '') => { results.push(`${c ? 'PASS' : 'FAIL'}  ${n}${x !== '' ? '  (' + x + ')' : ''}`); return c; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const procs = [];
function run(args, env = {}, waitFor = 'READY', timeout = 120_000) {
  const k = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); procs.push(k); let out = '';
  k.stdout.on('data', (d) => (out += d)); k.stderr.on('data', (d) => (out += d));
  return new Promise((res, rej) => { const t = setTimeout(() => rej(new Error('timeout starting ' + args.join(' ') + '\n' + out)), timeout); const chk = () => { if (out.includes(waitFor)) { clearTimeout(t); res({ k, out: () => out }); } }; k.stdout.on('data', chk); chk(); });
}
async function waitFor(fn, ms, step = 300) { const end = Date.now() + ms; while (Date.now() < end) { try { if (await fn()) return true; } catch {} await sleep(step); } return false; }
const fmtAmount = (n) => n.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 6 });
const TTL = 45_000;
const DECISION_RE = /\/v1\/approvals\/apr_[0-9a-f]{16}\/decision$/;

(async () => {
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-e2e74-')); const BPORT = 18831, DPORT = 4231, FPORT = 18832, FDPORT = 4232;
  await run(['--no-warnings', 'dashboard/dev/demo-backend.ts', '--port', String(BPORT), '--dir', DIR, '--quiet-traffic', '--approval-ttl-ms', String(TTL), '--rate-limit', '5000']);
  await run(['dashboard/serve.mjs', String(DPORT)], { AIF_API_URL: `http://127.0.0.1:${BPORT}`, AIF_DASHBOARD_LOG: '0' }, 'AIF Command Center');
  await run(['dashboard/test/fake-backend-7.4.mjs', String(FPORT)], {}, 'fake backend 7.4');
  await run(['dashboard/serve.mjs', String(FDPORT)], { AIF_API_URL: `http://127.0.0.1:${FPORT}`, AIF_DASHBOARD_LOG: '0', AIF_PROXY_TIMEOUT_MS: '2000' }, 'AIF Command Center');
  const creds = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-credentials.json'), 'utf8')); const cred = (u) => creds.find((c) => c.userId === u);
  const st = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-state.json'), 'utf8'));
  const B = `http://127.0.0.1:${BPORT}`, D = `http://127.0.0.1:${DPORT}`, FD = `http://127.0.0.1:${FDPORT}`;
  const apiLogin = async (u) => (await (await fetch(B + '/v1/auth/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ orgId: cred(u).orgId, userId: u, password: cred(u).password }) })).json()).data.token;
  const apiGet = async (tok, p) => (await (await fetch(B + p, { headers: { authorization: `Bearer ${tok}` } })).json()).data;
  const root = await apiLogin('nw-root');
  // approvals are requested in sessions opened by nw-root, so nw-root may NOT decide them (separation of duties) and nw-approver may
  const rb = st.agents['northwind-demo'][1];
  const sid = (await (await fetch(B + '/v1/sessions', { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${root}` }, body: JSON.stringify({ agentId: rb.id, instruction: 'e2e 7.4 refunds', intentContract: { objective: 'e2e 7.4 refunds', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'the test program is the agent and reads nothing else' } }) })).json()).data.sessionId;
  const as1 = await require('./agent.cjs').agent(B, root, cred('nw-root').password, sid);
  let n = 0;
  const newApproval = async () => { n++; const amount = 300 + n + 0.25;
    const j = await as1({ sessionId: sid, tool: 'issue_refund', args: { customer_id: 700 + n, amount }, idempotencyKey: `e2e74-${n}` });
    if (!j.data?.approvalId) throw new Error('no approval: ' + JSON.stringify(j)); return { id: j.data.approvalId, amount }; };
  const record = async (id) => apiGet(root, `/v1/approvals/${id}`);
  const auditFor = async (id, type) => (await apiGet(root, `/v1/monitor/audit?approvalId=${id}${type ? `&type=${type}` : ''}&limit=50`)).items;

  const browser = await chromium.launch(); const errs = [];
  const open = async (u, opts = { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }, base = D) => {
    const ctx = await browser.newContext(opts); const p = await ctx.newPage(); const writes = []; const all = [];
    p.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errs.push(m.text()); }); p.on('pageerror', (e) => errs.push(e.message));
    p.on('request', (r) => { all.push(`${r.method()} ${r.url()}`); if (r.method() !== 'GET') writes.push(`${r.method()} ${r.url().replace(base, '')}`); });
    await p.goto(base + '/', { waitUntil: 'networkidle' });
    const c = u === 'fake-approver' ? { orgId: 'fake-org', password: 'synthetic-password-1' } : cred(u);
    await p.fill('#orgId', c.orgId); await p.fill('#userId', u); await p.fill('#password', c.password); await p.click('#loginbtn');
    await p.waitForSelector('[data-banner]', { timeout: 30000 }); await p.waitForTimeout(800);
    return { ctx, p, writes, all };
  };
  const toApprovals = async (p) => { if (await p.isVisible('#hamb')) { await p.click('#hamb'); await p.waitForTimeout(250); } await p.click('.sidebar [data-route="approvals"]'); await p.waitForTimeout(500); };
  const decisions = (w) => w.filter((x) => DECISION_RE.test(x.split(' ')[1]));
  const review = async (p, id) => { await p.click('#refreshnow').catch(() => {}); await p.waitForSelector(`[data-review="${id}"]`, { timeout: 20000 }); await p.click(`[data-section="approvals"] [data-review="${id}"], [data-review="${id}"]`); await p.waitForSelector(`[data-section="approval-detail"][data-approval="${id}"]`, { timeout: 15000 }); await p.waitForTimeout(300); };
  const outcome = async (p, ms = 30000) => { await p.waitForSelector('[data-outcome]', { timeout: ms }); return p.getAttribute('[data-outcome]', 'data-outcome'); };
  const overflow = (p) => p.evaluate(() => document.documentElement.scrollWidth > innerWidth);
  /** Full-page screenshot, plus (when `sel` is given) a viewport screenshot with that element centred: fixed bars can cover parts of a stitched full-page image. */
  const snap = async (p, name, sel) => { await p.screenshot({ path: path.join(SHOTS, name + '.png'), fullPage: true });
    if (sel && await p.$(sel)) { await p.$eval(sel, (e) => e.scrollIntoView({ block: 'center' })); await p.waitForTimeout(200); await p.screenshot({ path: path.join(SHOTS, name + '-view.png') }); } };

  /* ---------- A. desktop approve flow ---------- */
  const A1 = await newApproval();
  const A = await open('nw-approver'); await toApprovals(A.p);
  await A.p.click('#refreshnow'); await A.p.waitForSelector(`[data-review="${A1.id}"]`, { timeout: 20000 });
  ok('list: no decision control on the list (only "Review details")', (await A.p.$$eval('button', (b) => b.filter((x) => /Approve|Reject/.test(x.textContent)).length)) === 0 && (await A.p.$$('[data-review]')).length > 0);
  const card = await A.p.$(`[data-section="approvals"] [data-review="${A1.id}"]`); const cardBox = await card.evaluateHandle((b) => b.closest('.card'));
  await cardBox.click({ position: { x: 20, y: 20 } }); await cardBox.dblclick({ position: { x: 30, y: 30 } }); await A.p.keyboard.press('Enter'); await A.p.waitForTimeout(400);
  ok('row / card click, double-click and Enter decide nothing', decisions(A.writes).length === 0 && (await record(A1.id)).status === 'PENDING');
  await snap(A.p, 'desktop-01-approvals-list');
  await review(A.p, A1.id);
  const R1 = await record(A1.id); const det = await A.p.textContent('[data-section="approval-detail"]');
  ok('detail: exact record from the backend (tool, agent, amount, binding hash, arguments, risk, expiry)', det.includes('issue_refund') && det.includes(rb.id) && det.includes(fmtAmount(A1.amount)) && det.includes(R1.bindingHash) && det.includes(`"amount": ${A1.amount}`) && /HIGH|MEDIUM|LOW|CRITICAL/i.test(det) && det.includes('Expires'));
  ok('detail: target system from the tool catalog', /pay\s*\(tool catalog\)/.test(det));
  await snap(A.p, 'desktop-02-approval-detail');
  await A.p.click('[data-decide="APPROVED"]'); await A.p.waitForSelector('[data-confirm="APPROVED"]');
  ok('confirmation: confirm is disabled until the review box is ticked', await A.p.$eval('#afconfirm', (b) => b.disabled));
  await A.p.$eval('#afconfirm', (b) => { b.disabled = false; b.click(); b.disabled = true; }); await A.p.waitForTimeout(400);    // even a forced click on the unticked confirmation
  ok('a forced click without the review tick sends nothing', decisions(A.writes).length === 0);
  const ctext = await A.p.textContent('[data-confirm]');
  ok('confirmation restates the exact operation (tool, agent, amount, approval id, binding, expiry)', ctext.includes('issue_refund') && ctext.includes(rb.id) && ctext.includes(fmtAmount(A1.amount)) && ctext.includes(A1.id) && ctext.includes(R1.bindingHash.slice(0, 16)) && /expires/.test(ctext));
  await A.p.check('#afreviewed'); ok('confirmation: an approval stays disabled until the password is entered too', await A.p.$eval('#afconfirm', (b) => b.disabled)); await A.p.uncheck('#afreviewed');
  await A.p.fill('#afpassword', 'not-the-' + 'password'); await A.p.check('#afreviewed'); const w0 = decisions(A.writes).length; await A.p.click('#afconfirm');
  ok('wrong password: REFUSED by the backend, still PENDING, one request, the page keeps no password and the session continues', (await outcome(A.p)) === 'refused' && (await record(A1.id)).status === 'PENDING' && decisions(A.writes).length === w0 + 1 && !(await A.p.content()).includes('not-the-' + 'password') && !(await A.p.$('#loginbtn')));
  await A.p.click('[data-decide="APPROVED"]'); A.writes.splice(0); await A.p.fill('#afpassword', cred('nw-approver').password);
  await A.p.fill('#afreason', 'Verified with the customer (synthetic)'); await A.p.check('#afreviewed');
  await snap(A.p, 'desktop-03-confirm-approval', '[data-confirm]');
  await A.p.dblclick('#afconfirm');
  ok('desktop approve: backend result shown as RECORDED', (await outcome(A.p)) === 'recorded' && /Recorded by the backend: APPROVED/.test(await A.p.textContent('[data-outcome]')));
  ok('double-click on confirm sent exactly ONE decision request', decisions(A.writes).length === 1, decisions(A.writes).join(','));
  const R1b = await record(A1.id);
  ok('the backend has the decision: APPROVED by nw-approver; the page shows the re-read status', R1b.status === 'APPROVED' && R1b.decidedBy === 'nw-approver' && (await A.p.getAttribute('[data-current-status]', 'data-current-status')) === 'APPROVED');
  const ad = await auditFor(A1.id, 'approval.decided');
  ok('audit: one approval.decided with decider, decision and reason', ad.length === 1 && ad[0].data.by === 'nw-approver' && ad[0].data.decision === 'APPROVED' && ad[0].data.reason === 'Verified with the customer (synthetic)');
  await snap(A.p, 'desktop-04-approval-recorded', '[data-outcome]');
  await A.p.click('#afback'); await A.p.click('#refreshnow'); await A.p.waitForTimeout(1500);
  const eff = (await apiGet(root, '/v1/monitor/approvals?limit=1')).counts.byEffectiveStatus.PENDING;
  ok('after the decision: pending badge = backend effective pending count', (await A.p.textContent('#navpending')).trim() === String(eff), String(eff));

  /* ---------- B. concurrent decisions: two sessions confirm at the same moment ---------- */
  const C1 = await newApproval(); const P2 = await open('nw-approver'); await toApprovals(P2.p);
  await review(A.p, C1.id); await review(P2.p, C1.id);
  await A.p.click('[data-decide="APPROVED"]'); await P2.p.click('[data-decide="REJECTED"]');
  await A.p.fill('#afpassword', cred('nw-approver').password); await A.p.check('#afreviewed'); await P2.p.check('#afreviewed');
  await Promise.all([A.p.click('#afconfirm'), P2.p.click('#afconfirm')]);
  const [o1, o2] = await Promise.all([outcome(A.p), outcome(P2.p)]);
  ok('concurrent: exactly one page shows RECORDED, the other a non-success', [o1, o2].filter((x) => x === 'recorded').length === 1 && [o1, o2].every((x) => ['recorded', 'refused', 'not_submitted'].includes(x)), `${o1}/${o2}`);
  ok('concurrent: the backend recorded exactly one decision', (await auditFor(C1.id, 'approval.decided')).length === 1);
  const loser = o1 === 'recorded' ? P2.p : A.p; ok('concurrent: the losing page never claims success', !/Recorded by the backend/.test(await loser.textContent('[data-section="approval-detail"]')));
  await snap(loser, 'desktop-05-concurrent-not-decided', '[data-outcome]');
  await P2.ctx.close();

  /* ---------- C. stale view: the backend refuses (409) and the page shows NOT decided ---------- */
  const S1 = await newApproval(); await A.p.click('#afback'); await review(A.p, S1.id);
  await A.p.click('[data-decide="APPROVED"]'); await A.p.fill('#afpassword', cred('nw-approver').password); await A.p.check('#afreviewed');
  const snapshot = await record(S1.id); const apTok = await apiLogin('nw-approver');
  const other = await fetch(B + `/v1/approvals/${S1.id}/decision`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${apTok}` }, body: JSON.stringify({ decision: 'REJECTED', reason: 'decided elsewhere', expectedBindingHash: snapshot.bindingHash }) });
  ok('precondition: decided elsewhere first', other.status === 200);
  let served = false;     // the pre-submit re-read returns the stale PENDING snapshot, exactly as in a race window
  await A.p.route(`**/v1/approvals/${S1.id}`, (r) => { if (!served && r.request().method() === 'GET') { served = true; r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, data: snapshot }) }); } else r.continue(); });
  const before = decisions(A.writes).length; await A.p.click('#afconfirm');
  ok('stale view: backend 409 shown as NOT decided, then the real status', (await outcome(A.p)) === 'refused' && /NOT decided/.test(await A.p.textContent('[data-outcome]')) && (await A.p.getAttribute('[data-current-status]', 'data-current-status')) === 'REJECTED');
  ok('stale view: one request sent, refused by the backend (still REJECTED by the other decision)', decisions(A.writes).length === before + 1 && (await record(S1.id)).status === 'REJECTED' && (await auditFor(S1.id, 'approval.decided')).length === 1);
  await A.p.unroute(`**/v1/approvals/${S1.id}`);
  await snap(A.p, 'desktop-06-stale-refused-409', '[data-outcome]');

  /* ---------- D. separation of duties (nw-root opened the session) ---------- */
  const SD = await newApproval(); const R = await open('nw-root'); await toApprovals(R.p); await review(R.p, SD.id);
  ok('separation of duties: no decision controls, the reason is shown', !(await R.p.$('[data-decide]')) && /separation of duties/.test(await R.p.textContent('[data-blocked]')));
  await snap(R.p, 'desktop-07-separation-of-duties', '[data-blocked]');
  const sodTok = root; const sh = (await record(SD.id)).bindingHash;
  const sod = await fetch(D + `/v1/approvals/${SD.id}/decision`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${sodTok}` }, body: JSON.stringify({ decision: 'APPROVED', expectedBindingHash: sh, password: cred('nw-root').password }) });
  const sodJ = await sod.json();
  ok('separation of duties: a direct request through the dashboard server is refused by AIF (403) and audited', sod.status === 403 && sodJ.error.code === 'SEPARATION_OF_DUTIES' && (await record(SD.id)).status === 'PENDING' && (await auditFor(SD.id, 'approval.decision_refused')).some((e) => e.data.by === 'nw-root' && e.data.code === 'SEPARATION_OF_DUTIES'));
  // audit references are visible to a role with audit:read
  await R.p.click('#afback'); await R.p.click('[data-section="approval-history"] [data-review="' + A1.id + '"]').catch(async () => { await review(R.p, A1.id); }); await R.p.waitForSelector(`[data-approval="${A1.id}"]`);
  await R.p.waitForTimeout(800); const refs = await R.p.textContent('[data-section="approval-audit"]');
  ok('audit references: the approval.decided entry (by nw-approver) and the request are listed', /approval\.decided/.test(refs) && /nw-approver/.test(refs) && /approval\.requested/.test(refs));
  await snap(R.p, 'desktop-08-audit-references', '[data-section="approval-audit"]');
  // RBAC: an auditor cannot reach the approval screens
  const AU = await open('nw-auditor'); await toApprovals(AU.p);
  ok('auditor: approvals UNAVAILABLE, no review / decision controls', /UNAVAILABLE/.test(await AU.p.innerHTML('.content')) && !(await AU.p.$('[data-review]')) && !(await AU.p.$('[data-decide]')));
  await AU.ctx.close();

  /* ---------- E. tablet: reject flow ---------- */
  const T1 = await newApproval(); const T = await open('nw-approver', { viewport: { width: 900, height: 1180 }, deviceScaleFactor: 2 }); await toApprovals(T.p);
  await snap(T.p, 'tablet-01-approvals-list');
  await review(T.p, T1.id); await snap(T.p, 'tablet-02-approval-detail');
  await T.p.click('[data-decide="REJECTED"]'); await T.p.fill('#afreason', 'Not authorised by the account owner'); await T.p.check('#afreviewed');
  ok('tablet: no horizontal overflow on detail + confirmation', !(await overflow(T.p)));
  await snap(T.p, 'tablet-03-confirm-rejection', '[data-confirm]');
  await T.p.click('#afconfirm');
  ok('tablet reject: RECORDED REJECTED; backend agrees; reason audited', (await outcome(T.p)) === 'recorded' && (await record(T1.id)).status === 'REJECTED' && (await auditFor(T1.id, 'approval.decided'))[0]?.data.reason === 'Not authorised by the account owner');
  await snap(T.p, 'tablet-04-rejection-recorded', '[data-outcome]'); await T.ctx.close();

  /* ---------- F. mobile: approve flow ---------- */
  const M1 = await newApproval(); const Mo = await open('nw-approver', devices['iPhone 13']); await toApprovals(Mo.p);
  await snap(Mo.p, 'mobile-01-approvals-list');
  await review(Mo.p, M1.id); await snap(Mo.p, 'mobile-02-approval-detail');
  await Mo.p.click('[data-decide="APPROVED"]'); await Mo.p.fill('#afpassword', cred('nw-approver').password); await Mo.p.check('#afreviewed');
  ok('mobile: no horizontal overflow on detail + confirmation', !(await overflow(Mo.p)));
  await snap(Mo.p, 'mobile-03-confirm-approval', '[data-confirm]');
  await Mo.p.tap('#afconfirm');
  ok('mobile approve: RECORDED; backend agrees; one request', (await outcome(Mo.p)) === 'recorded' && (await record(M1.id)).status === 'APPROVED' && decisions(Mo.writes).length === 1);
  await snap(Mo.p, 'mobile-04-approval-recorded', '[data-outcome]'); await Mo.ctx.close();

  /* ---------- G. expiry while the confirmation is open ---------- */
  const E1 = await newApproval(); await A.p.click('#afback'); await review(A.p, E1.id);
  await A.p.click('[data-decide="APPROVED"]'); await A.p.fill('#afpassword', cred('nw-approver').password); await A.p.check('#afreviewed');
  const exp = (await record(E1.id)).expiresAt; await sleep(Math.max(0, exp - Date.now() + 1500));
  const beforeE = decisions(A.writes).length; await A.p.click('#afconfirm');
  ok('expired while open: NOT submitted, nothing sent, status EXPIRED', (await outcome(A.p)) === 'not_submitted' && /EXPIRED/.test(await A.p.textContent('[data-outcome]')) && decisions(A.writes).length === beforeE);
  const late = await fetch(D + `/v1/approvals/${E1.id}/decision`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${apTok}` }, body: JSON.stringify({ decision: 'APPROVED', expectedBindingHash: (await record(E1.id)).bindingHash, password: cred('nw-approver').password }) });
  ok('expired: a direct request is refused by AIF (409)', late.status === 409);
  await snap(A.p, 'desktop-09-expired-not-submitted', '[data-outcome]');

  /* ---------- H. browser security on the approver page ---------- */
  ok('nothing in localStorage / sessionStorage / cookies', await A.p.evaluate(() => localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''));
  const html = await A.p.content(); ok('no password, token or approval signature in the DOM', !html.includes(cred('nw-approver').password) && !/aift\.tok_[0-9a-f]{18}\./.test(html) && !/"sig"|dedupeKey/.test(html));
  ok('only GET + login + decision requests, all to the dashboard origin', A.writes.every((x) => x === 'POST /v1/auth/login' || DECISION_RE.test(x.split(' ')[1])) && A.all.every((x) => x.split(' ')[1].startsWith(D)), A.writes.join(','));

  /* ---------- I. session revoked during review ---------- */
  const V1 = await newApproval(); await A.p.click('#afback'); await review(A.p, V1.id); await A.p.click('[data-decide="APPROVED"]'); await A.p.fill('#afpassword', cred('nw-approver').password); await A.p.check('#afreviewed');
  execFileSync(process.execPath, ['--no-warnings', 'src/cli.ts', 'revoke-tokens', '--org', 'northwind-demo', '--user', 'nw-approver'], { cwd: ROOT, env: { ...process.env, AIF_DB_PATH: path.join(DIR, 'aif.db'), AIF_ANCHOR_DIR: path.join(DIR, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(DIR, 'signing.key') } });
  const beforeV = decisions(A.writes).length; await A.p.click('#afconfirm');
  ok('revoked session: back to sign-in, no decision sent, approval still PENDING', await waitFor(async () => (await A.p.evaluate(() => window.__AIF_MODE__())) === 'login', 15000) && decisions(A.writes).length === beforeV && (await record(V1.id)).status === 'PENDING');
  await A.ctx.close(); await R.ctx.close();

  /* ---------- J. failures and uncertain outcomes (fixture) ---------- */
  const F = await open('fake-approver', { viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }, FD); await toApprovals(F.p);
  const expect = { a0: 'unknown', b0: 'unknown', c0: 'unknown', d0: 'unknown', e0: 'not_submitted', f0: 'not_submitted' };
  // UI-1: a late focus() or a poll that ends during the confirmation once moved a filled-in password into the Reason box (about 1 in 10)
  let strayed = 0; for (let i = 0; i < 25; i++) {
    const id = `apr_00000000000000${i % 2 ? 'a0' : 'b0'}`; if (await F.p.$('#afback')) await F.p.click('#afback'); await F.p.click(`[data-section="approvals"] [data-review="${id}"]`); await F.p.waitForSelector(`[data-approval="${id}"]`);
    await F.p.click('[data-decide="APPROVED"]'); await F.p.fill('#afpassword', 'synthetic-password-1'); await F.p.check('#afreviewed'); await F.p.waitForTimeout(60);
    if (!(await F.p.evaluate(() => document.querySelector('#afpassword').value.length === 20 && document.querySelector('#afreason').value === '' && !document.querySelector('#afconfirm').disabled))) strayed++; await F.p.click('#afcancel');
  }
  ok('a password filled in at once stays in the password box, never in the recorded reason', strayed === 0, `${strayed} of 25`);
  for (const [m, want] of Object.entries(expect)) {
    const id = `apr_00000000000000${m}`;
    if (await F.p.$('#afback')) await F.p.click('#afback');
    await F.p.waitForSelector(`[data-review="${id}"]`); await F.p.click(`[data-section="approvals"] [data-review="${id}"]`); await F.p.waitForSelector(`[data-approval="${id}"]`);
    await F.p.click('[data-decide="APPROVED"]'); if (want === 'not_submitted') await fetch(`http://127.0.0.1:${FPORT}/__change?${m}`); await F.p.fill('#afpassword', 'synthetic-password-1'); await F.p.check('#afreviewed'); await F.p.click('#afconfirm');
    const got = await outcome(F.p, 30000); const txt = await F.p.textContent('[data-section="approval-detail"]');
    ok(`fixture ${m}: outcome ${want}, never shown as a success`, got === want && !/Recorded by the backend/.test(txt), got);
    if (want === 'unknown') ok(`fixture ${m}: "may or may not have been applied" and the re-read status (PENDING) shown`, /may or may not have been applied/.test(txt) && (await F.p.getAttribute('[data-current-status]', 'data-current-status')) === 'PENDING');
    if (m === 'a0') await snap(F.p, 'errors-01-timeout-outcome-unknown', '[data-outcome]');
    if (m === 'b0') await snap(F.p, 'errors-02-http500-outcome-unknown', '[data-outcome]');
    if (m === 'f0') await snap(F.p, 'errors-03-changed-not-submitted', '[data-outcome]');
  }
  const counts = await (await fetch(`http://127.0.0.1:${FPORT}/__posts`)).json();
  ok('fixture: one request each for the failing decisions, NONE for the changed records', counts.a0 === 1 && counts.b0 === 1 && counts.c0 === 1 && counts.d0 === 1 && !counts.e0 && !counts.f0, JSON.stringify(counts));
  // the record changed BEFORE the confirmation was opened: the confirmation shows the changed record, and exactly that one is sent
  await F.p.click('#afback'); await F.p.click('[data-section="approvals"] [data-review="apr_00000000000000f0"]'); await F.p.waitForSelector('[data-approval="apr_00000000000000f0"]'); await F.p.click('[data-decide="APPROVED"]');
  const shown = await F.p.textContent('[data-confirm]'); await F.p.fill('#afpassword', 'synthetic-password-1'); await F.p.check('#afreviewed'); const [sent] = await Promise.all([F.p.waitForRequest((r) => DECISION_RE.test(r.url())), F.p.click('#afconfirm')]);
  ok('fixture: a record that changed before the confirmation is confirmed as shown there', sent.postDataJSON().expectedBindingHash.startsWith('bbbbbb') && shown.includes('bbbbbb'));
  ok('fixture: nothing was retried automatically', Object.values(counts).every((x) => x === 1));
  await F.ctx.close();

  ok('no console errors or page errors', errs.length === 0, JSON.stringify(errs).slice(0, 400));
  console.log(results.join('\n')); console.log(`${results.filter((r) => r.startsWith('PASS')).length}/${results.length} passed`);
  await browser.close(); procs.forEach((k) => k.kill('SIGKILL')); process.exit(results.every((r) => r.startsWith('PASS')) ? 0 : 1);
})().catch((e) => { console.error(e); console.log(results.join('\n')); procs.forEach((k) => k.kill('SIGKILL')); process.exit(2); });

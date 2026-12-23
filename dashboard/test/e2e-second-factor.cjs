/**
 * Second factor in a real browser (Chromium via Playwright), real AIF API with synthetic accounts: turn on, sign in, approve, turn off,
 * on a desktop and on a phone. Results are checked against the API independently.
 *   node dashboard/test/e2e-second-factor.cjs <screenshot dir>
 */
const { chromium, devices } = require('playwright');
const { spawn, execFileSync } = require('node:child_process');
const fs = require('node:fs'); const path = require('node:path'); const os = require('node:os');
const ROOT = path.resolve(__dirname, '..', '..'); const SHOTS = process.argv[2] || path.join(os.tmpdir(), 'aif-shots-2f'); fs.mkdirSync(SHOTS, { recursive: true });
const results = []; const ok = (n, c, x = '') => { results.push(`${c ? 'PASS' : 'FAIL'}  ${n}${x !== '' ? '  (' + x + ')' : ''}`); return c; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const procs = [];
function run(args, env = {}, waitFor = 'READY', timeout = 120_000) {
  const k = spawn(process.execPath, args, { cwd: ROOT, env: { ...process.env, ...env }, stdio: ['ignore', 'pipe', 'pipe'] }); procs.push(k); let out = '';
  k.stdout.on('data', (d) => (out += d)); k.stderr.on('data', (d) => (out += d));
  return new Promise((res, rej) => { const t = setTimeout(() => rej(new Error('timeout starting ' + args.join(' ') + '\n' + out)), timeout); const chk = () => { if (out.includes(waitFor)) { clearTimeout(t); res({ k, out: () => out }); } }; k.stdout.on('data', chk); chk(); });
}
async function waitFor(fn, ms, step = 300) { const end = Date.now() + ms; while (Date.now() < end) { try { if (await fn()) return true; } catch {} await sleep(step); } return false; }

(async () => {
  const { totp, stepAt } = await import(path.join(ROOT, 'src/auth/second-factor.ts'));
  const DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-e2e2f-')); const BPORT = 18851, DPORT = 4251;
  await run(['--no-warnings', 'dashboard/dev/demo-backend.ts', '--port', String(BPORT), '--dir', DIR, '--quiet-traffic', '--rate-limit', '5000', '--require-second-factor']);
  await run(['dashboard/serve.mjs', String(DPORT)], { AIF_API_URL: `http://127.0.0.1:${BPORT}`, AIF_DASHBOARD_LOG: '0' }, 'AIF Command Center');
  const creds = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-credentials.json'), 'utf8')); const cred = (u) => creds.find((c) => c.userId === u); const st = JSON.parse(fs.readFileSync(path.join(DIR, 'demo-state.json'), 'utf8'));
  let B = `http://127.0.0.1:${BPORT}`, D = `http://127.0.0.1:${DPORT}`; let U = cred('nw-approver');
  const call = async (method, p, tok, body) => { const r = await fetch(B + p, { method, headers: { ...(body ? { 'content-type': 'application/json' } : {}), ...(tok ? { authorization: `Bearer ${tok}` } : {}) }, ...(body ? { body: JSON.stringify(body) } : {}) }); return { status: r.status, data: (await r.json()).data }; };
  const root = (await call('POST', '/v1/auth/login', null, { orgId: cred('nw-root').orgId, userId: 'nw-root', password: cred('nw-root').password })).data.token; const rb = st.agents['northwind-demo'][1];
  const sid = (await call('POST', '/v1/sessions', root, { agentId: rb.id, instruction: 'e2e second factor', intentContract: { objective: 'e2e second factor', allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'], outsideContentTrusted: 'the test program is the agent and reads nothing else' } })).data.sessionId;
  // nw-root has no second factor yet, so the API gives no ticket; whoever administers the AIF computer can
  ok('without a second factor nobody gets a ticket for an agent over the API', (await call('POST', `/v1/sessions/${sid}/ticket`, root, { confirmPassword: cred('nw-root').password })).status === 403);
  const tf = path.join(DIR, 'ticket'); execFileSync(process.execPath, ['--no-warnings', 'src/cli.ts', 'issue-ticket', '--org', cred('nw-root').orgId, '--user', 'nw-root', '--session', sid, '--out', tf], { env: { ...process.env, AIF_DB_PATH: path.join(DIR, 'aif.db'), AIF_ANCHOR_DIR: path.join(DIR, 'anchors'), AIF_SIGNING_KEY_FILE: path.join(DIR, 'signing.key') } });
  const as1 = await require('./agent.cjs').withTicket(B, fs.readFileSync(tf, 'utf8'));
  const approval = async () => { const r = await as1({ sessionId: sid, tool: 'issue_refund', args: { customer_id: 801, amount: 321.5 }, idempotencyKey: 'e2e-2f-1' }); if (!r.data?.approvalId) throw new Error('no approval ' + JSON.stringify(r)); return r.data.approvalId; };
  const browser = await chromium.launch(); const errs = [];
  const open = async (opts) => { const ctx = await browser.newContext(opts); const p = await ctx.newPage(); p.on('console', (m) => { if (m.type() === 'error' && !/Failed to load resource/.test(m.text())) errs.push(m.text()); }); p.on('pageerror', (e) => errs.push(e.message)); await p.goto(D + '/', { waitUntil: 'networkidle' }); return p; };
  const signIn = async (p, code = '') => { await p.fill('#orgId', U.orgId); await p.fill('#userId', 'nw-approver'); await p.fill('#password', U.password); await p.fill('#code', code); await p.click('#loginbtn'); };
  const inside = (p) => p.waitForSelector('#usermenu', { timeout: 30000 }); const snap = async (p, n) => { await p.screenshot({ path: path.join(SHOTS, n + '.png') }); };
  const panel = async (p) => { await p.click('#usermenu'); await p.click('#secondfactor'); await p.waitForSelector('#sfstart'); }; const wide = (p) => p.evaluate(() => document.documentElement.scrollWidth > innerWidth);
  let secret, last = 0; /** a code that was not used yet: waits for the next 30 seconds when needed */
  const code = async () => { while (stepAt(Date.now()) <= last) await sleep(500); last = stepAt(Date.now()); return totp(secret, last); };

  const p = await open({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }); await signIn(p); await inside(p);
  ok('required and not set up: the page to set it up comes first', !!(await p.waitForSelector('#sfstart', { timeout: 5000 }).catch(() => null)) && /AIF requires it/.test(await p.textContent('#secondview')) && !/password alone/.test(await p.textContent('#secondview')));
  ok('the live status is shown there at once', /LIVE/.test(await p.textContent('#conn')));
  await p.click('#usermenu'); ok('the account menu says it is needed', /needed/.test(await p.textContent('#secondfactor'))); await p.click('#secondfactor'); await p.waitForSelector('#sfstart'); await snap(p, '01-off');
  await p.fill('#sfpassword', 'not-the-' + 'password'); await p.click('#sfstart button'); await p.waitForSelector('#sferror'); ok('a wrong password starts nothing', !(await p.$('#sfsecret')));
  await p.fill('#sfpassword', U.password); await p.click('#sfstart button'); await p.waitForSelector('#sfsecret'); secret = (await p.textContent('#sfsecret')).replace(/ /g, ''); ok('the key is shown for the app', /^[A-Z2-7]{32}$/.test(secret)); ok('and as a link for the phone', (await p.getAttribute('#sfuri', 'href')).startsWith('otpauth://totp/')); await snap(p, '02-key');
  await p.waitForTimeout(6500); ok('polling does not empty the form', !!(await p.$('#sfsecret')));
  await p.fill('#sfcode', totp(secret, stepAt(Date.now()) + 50)); await p.click('#sfconfirm button'); await p.waitForSelector('#sferror'); ok('a wrong code keeps the key on the page', (await p.textContent('#sfsecret')).replace(/ /g, '') === secret);
  await p.fill('#sfcode', await code()); await p.click('#sfconfirm button'); await p.waitForSelector('#sfcodes'); const rec = await p.$$eval('#sfcodes li', (l) => l.map((x) => x.textContent)); ok('ten recovery codes are shown', rec.length === 10); await snap(p, '03-recovery');
  await p.click('#sfdone'); await p.waitForSelector('#sfleft'); ok('then never again', !(await p.content()).includes(rec[0])); ok('nothing is kept in the browser', !(await p.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]))).includes(secret));

  const id = await approval(); await p.click('.sidebar [data-route="approvals"]'); await p.click('#refreshnow').catch(() => {}); await p.waitForSelector(`[data-review="${id}"]`, { timeout: 20000 }); await p.click(`[data-review="${id}"]`);
  await p.waitForSelector('[data-decide="APPROVED"]', { timeout: 20000 }); await p.click('[data-decide="APPROVED"]'); await p.waitForSelector('#afcode'); await p.check('#afreviewed'); await p.fill('#afpassword', U.password); ok('password alone: the button stays off', await p.isDisabled('#afconfirm')); await p.fill('#afcode', await code()); await p.waitForTimeout(6500); ok('polling keeps the code', (await p.inputValue('#afcode')).length === 6); await snap(p, '04-approve');
  await p.click('#afconfirm'); await p.waitForSelector('[data-outcome]', { timeout: 30000 }); ok('approved with password and code', ['APPROVED', 'EXECUTED', 'CONSUMED'].includes((await call('GET', `/v1/approvals/${id}`, root)).data.status), (await call('GET', `/v1/approvals/${id}`, root)).data.status);

  const m = await open({ ...devices['iPhone 13'] }); await signIn(m); await m.waitForTimeout(1500); ok('sign-in with the password alone is refused', !(await m.$('#usermenu')) && /invalid credentials/.test(await m.textContent('body'))); ok('phone: the sign-in page fits', !(await wide(m))); await snap(m, '05-phone-signin');
  await signIn(m, rec[0]); await inside(m); ok('a recovery code signs in', true); await panel(m); ok('and is used up', (await m.textContent('#sfleft')) === '9'); ok('phone: the page fits', !(await wide(m))); await snap(m, '06-phone-on');
  ok('required: there is no way to turn it off', !(await m.$('#sfoff')));

  // the same account name in a second AIF where the second factor is optional: turn off
  const DIR2 = fs.mkdtempSync(path.join(os.tmpdir(), 'aif-e2e2f-')); await run(['--no-warnings', 'dashboard/dev/demo-backend.ts', '--port', '18852', '--dir', DIR2, '--quiet-traffic', '--rate-limit', '5000']); await run(['dashboard/serve.mjs', '4252'], { AIF_API_URL: 'http://127.0.0.1:18852', AIF_DASHBOARD_LOG: '0' }, 'AIF Command Center');
  U = JSON.parse(fs.readFileSync(path.join(DIR2, 'demo-credentials.json'), 'utf8')).find((c) => c.userId === 'nw-approver'); B = 'http://127.0.0.1:18852'; D = 'http://127.0.0.1:4252'; last = 0; const who = { orgId: U.orgId, userId: 'nw-approver', password: U.password };
  const tok = (await call('POST', '/v1/auth/login', null, who)).data.token; secret = (await call('POST', '/v1/auth/second-factor/start', tok, { confirmPassword: U.password })).data.secret; await call('POST', '/v1/auth/second-factor/confirm', tok, { code: await code() });
  const o = await open({ ...devices['iPhone 13'] }); await signIn(o, await code()); await inside(o); ok('optional: sign-in opens the overview, not the setup', !(await o.$('#secondview'))); await panel(o);
  await o.click('#sfoff'); await o.waitForSelector('#sfremove'); await o.fill('#sfpassword', U.password); await o.fill('#sfcode', await code()); await o.click('#sfremove button[type=submit]'); await o.waitForFunction(() => /is off/.test(document.body.innerText)); ok('turned off with password and code', (await call('POST', '/v1/auth/login', null, who)).status === 200);
  ok('no error in the console', errs.length === 0, errs.join(' | ')); await browser.close();
})().catch((e) => ok('script finished', false, e.stack)).finally(() => { procs.forEach((k) => k.kill('SIGTERM')); console.log(results.join('\n')); const f = results.filter((r) => r.startsWith('FAIL')).length; console.log(`${results.length - f} passed, ${f} failed`); process.exit(f ? 1 : 0); });

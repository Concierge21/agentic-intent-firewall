const { chromium, devices } = require('playwright');
const S = process.argv[2] || '/tmp/aif-regression-shots/'; require('fs').mkdirSync(S, { recursive: true }); const URL = 'http://127.0.0.1:4173/';
const results = []; const ok = (name, cond, extra = '') => results.push(`${cond ? 'PASS' : 'FAIL'}  ${name}${extra ? '  (' + extra + ')' : ''}`);
(async () => {
  const b = await chromium.launch(); const errs = [];
  const watch = (p) => { p.on('console', (m) => { if (m.type() === 'error') errs.push(m.text()); }); p.on('pageerror', (e) => errs.push(e.message)); p.on('requestfailed', (r) => errs.push('failed ' + r.url())); };
  // desktop
  const ctx = await b.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 }); const p = await ctx.newPage(); watch(p);
  await p.goto(URL, { waitUntil: 'networkidle' });
  ok('boot screen removed', await p.$('#boot') === null);
  ok('demo banner visible on overview', await p.isVisible('.banner.demo'));
  const pills = await p.$$eval('.card.accent .status-row .pill', (x) => x.map((e) => e.textContent.trim()));
  ok('status badges make no ACTIVE/PROTECTED claim', pills.length === 4 && pills.every((t) => !/^(PROTECTED|ACTIVE|Operational|Enforcing|Online|Connected|Healthy)$/i.test(t)), pills.join(', '));
  await p.screenshot({ path: S + '01-command-center-desktop.png' });
  await p.screenshot({ path: S + '02-command-center-desktop-full.png', fullPage: true });
  const before = await p.textContent('.content .grid.cols-4'); await p.click('#range button[data-r="30d"]'); await p.waitForTimeout(200);
  ok('range 30d changes metrics', before !== await p.textContent('.content .grid.cols-4'));
  await p.click('#range button[data-r="7d"]');
  // chart hover (tooltip if the chart supports one)
  const chart = await p.$('.content svg'); if (chart) { const bx = await chart.boundingBox(); await p.mouse.move(bx.x + bx.width * 0.6, bx.y + bx.height / 2); }
  // notifications + account menu
  await p.click('#bell'); await p.waitForTimeout(250); ok('notifications panel opens', await p.isVisible('#notif.show'));
  ok('notifications labelled demo', /DEMO DATA/.test(await p.textContent('#notif')));
  await p.screenshot({ path: S + '03-notifications-panel.png' });
  await p.keyboard.press('Escape'); await p.waitForTimeout(200); ok('Escape closes notifications', !(await p.isVisible('#notif.show')));
  await p.click('#usermenu'); await p.waitForTimeout(150); ok('account menu opens', await p.isVisible('#acct.show'));
  ok('sign-out marked unavailable', await p.isDisabled('#acct .acct-item'));
  await p.screenshot({ path: S + '04-account-menu.png', clip: { x: 900, y: 0, width: 540, height: 360 } });
  await p.mouse.click(700, 500); ok('click outside closes account menu', !(await p.isVisible('#acct.show')));
  // every route
  for (const r of ['activity', 'threats', 'approvals', 'agents', 'finance', 'audit', 'settings', 'command']) {
    await p.click(`.sidebar [data-route="${r}"]`); await p.waitForTimeout(200);
    const t = await p.textContent('.content'); const over = await p.evaluate(() => document.documentElement.scrollWidth > innerWidth);
    ok(`route ${r} renders`, t.length > 200 && !over, `${t.length} chars, overflowX=${over}`);
    ok(`route ${r} carries DEMO/planned label`, /DEMO|Planned|planned|not built|Soon/i.test(t));
  }
  // activity: search, filter chips, expandable rows
  await p.click('.sidebar [data-route="activity"]'); await p.waitForTimeout(200);
  const rows = async () => p.$$eval('.content tbody tr:not([hidden]):not(.exp)', (r) => r.filter((x) => x.offsetParent !== null).length);
  const n0 = await rows(); const chip = await p.$('.content .chip[data-f="BLOCK"]');
  if (chip) { await chip.click(); await p.waitForTimeout(150); } const n1 = await rows();
  ok('activity decision filter narrows rows', !!chip && n1 < n0 && n1 > 0, `${n0} -> ${n1}`);
  const all = await p.$('.content .chip[data-f="all"], .content .chip[data-f="ALL"]'); if (all) await all.click();
  const search = await p.$('.content input[type="search"], .content input'); if (search) { await search.fill('refund'); await p.waitForTimeout(150); }
  const n2 = await rows(); ok('activity search filters rows', !!search && n2 > 0 && n2 < n0, `${n0} -> ${n2}`);
  if (search) await search.fill('');
  const exp = await p.$('.content tr[data-exp]'); if (exp) { await exp.click(); await p.waitForTimeout(150); }
  ok('activity row expands with details', !!exp && await p.$$eval('.content tr.exp, .content tr.detail, .content .expanded', (x) => x.some((e) => e.offsetParent !== null)));
  await p.screenshot({ path: S + '05-agent-activity-expanded.png' });
  for (const [r, f] of [['threats', '06-threat-monitoring.png'], ['approvals', '07-approvals.png'], ['finance', '08-financial-protection.png'], ['audit', '09-audit-center.png'], ['agents', '10-agents.png'], ['settings', '11-settings-planned.png']]) {
    await p.click(`.sidebar [data-route="${r}"]`); await p.waitForTimeout(200); await p.screenshot({ path: S + f, fullPage: true });
  }
  // keyboard navigation through the sidebar
  await p.focus('.sidebar [data-route="threats"]'); await p.keyboard.press('Enter'); await p.waitForTimeout(150);
  ok('sidebar works from the keyboard', (await p.textContent('#crumb')) === 'Threat Monitoring');
  // tablet
  const tab = await b.newContext({ viewport: { width: 900, height: 1180 }, deviceScaleFactor: 2 }); const pt = await tab.newPage(); watch(pt);
  await pt.goto(URL, { waitUntil: 'networkidle' }); ok('tablet: no horizontal overflow', !(await pt.evaluate(() => document.documentElement.scrollWidth > innerWidth)));
  await pt.screenshot({ path: S + '12-tablet-command-center.png' });
  // phone
  const ph = await b.newContext({ ...devices['iPhone 13'] }); const pm = await ph.newPage(); watch(pm);
  await pm.goto(URL, { waitUntil: 'networkidle' });
  ok('phone: no horizontal overflow', !(await pm.evaluate(() => document.documentElement.scrollWidth > innerWidth)));
  ok('phone: sidebar hidden until opened', !(await pm.isVisible('.sidebar.show')));
  await pm.screenshot({ path: S + '13-mobile-command-center.png' });
  await pm.screenshot({ path: S + '14-mobile-command-center-full.png', fullPage: true });
  await pm.click('#hamb'); await pm.waitForTimeout(300); ok('phone: hamburger opens sidebar drawer', await pm.isVisible('.sidebar.show'));
  await pm.screenshot({ path: S + '15-mobile-navigation-drawer.png' });
  await pm.click('.sidebar [data-route="approvals"]'); await pm.waitForTimeout(300);
  ok('phone: navigating closes drawer', !(await pm.isVisible('.sidebar.show')));
  ok('phone: approvals no overflow', !(await pm.evaluate(() => document.documentElement.scrollWidth > innerWidth)));
  await pm.screenshot({ path: S + '16-mobile-approvals.png' });
  ok('no console errors / failed requests (all viewports)', errs.length === 0, JSON.stringify(errs).slice(0, 300));
  console.log(results.join('\n')); console.log(`${results.filter((r) => r.startsWith('PASS')).length}/${results.length} passed`);
  await b.close();
})();

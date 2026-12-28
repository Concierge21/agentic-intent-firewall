// R02 of the NTF-1 review: changes to AIF that send something past the notification boundary. The three the reviewer got past every test (RV9, RV10, RV11) and other ways of doing the same are put into a COPY of the source, never into AIF itself.
// First layer: the program is read (test/support/ways-out.ts) and every new way out is a difference. Second layer: the changed copy is run against a server on this computer, and the connection is refused.
// (That second part stands in notice-bypass-run.test.ts.) Each run has its control: the same change with the second layer taken out does deliver. All data is invented.
import { test } from 'node:test'; import assert from 'node:assert/strict';
import { differences, waysOut } from '../support/ways-out.ts'; import { G, LIST, M, VARIATIONS, changed, src } from '../support/bypasses.ts';

test('the source as it is: every way out stands in the list with its reason, and the list has nothing else', () => { assert.deepEqual(differences(waysOut(src), LIST), []); assert.ok(Object.keys(src).length > 120, 'the whole program was read'); });
for (const [name, edits] of Object.entries(VARIATIONS)) test(`found by reading: ${name}`, () => { const files = new Set(edits.map(([f]) => f)); const d = differences(waysOut(changed(edits)), LIST); assert.ok(d.some((x) => x.startsWith('NEW ') && files.has(x.slice(4, x.indexOf(':')))), `not found: ${d.join('\n')}`); });
test('what the list itself has to say: a way out without a reason, one that is gone and one that stands there twice are differences too', () => {
  const [f, x] = Object.entries(LIST)[0], found = waysOut(src); assert.match(differences(found, { ...LIST, [f]: { ...x, why: 'ok' } })[0], /nobody said why/); assert.match(differences(found, { ...LIST, [f]: { ...x, ways: [...x.ways, 'fetch @ old'] } })[0], /^GONE/); assert.match(differences({ ...found, [f]: [...found[f], found[f][0]] }, LIST)[0], /^NEW/);
});
test('whatever the list says: only these files may open a connection or start a program at all, and only two make or send a notice', () => {
  const now = waysOut(src), having = (r: RegExp) => Object.keys(now).filter((f) => now[f].some((x) => r.test(x))).sort();
  assert.deepEqual(having(/^(fetch|WebSocket|http2?\.(request|get|connect)|https\.(request|get)) @/), ['src/host/gate.ts', 'src/host/main.ts', 'src/host/manager.ts', 'src/http-adapter.ts', 'src/http/agent.ts', 'src/netguard.ts', 'src/agent-room/filter.ts'].sort()); assert.equal(now[M].filter((x) => x.startsWith('fetch @')).length, 2, 'health and the own address');
  assert.deepEqual(having(/^(http|https)\.default @/), ['dashboard/serve.mjs', 'src/egress.ts', 'src/netguard.ts', 'src/notification-delivery.ts']); assert.deepEqual(having(/^attempt @/), ['src/host/queue.ts', 'src/notification-delivery.ts', 'src/notifier.ts']); assert.deepEqual(having(/^notify @ .*\.to\.notify\(/), ['src/notification-boundary.ts']); assert.deepEqual(having(/^releaseApproval @/), ['src/notification-boundary.ts']);
  assert.deepEqual(now[G].filter((x) => /^(fetch|https?\.|net\.|globalThis|module (http|https|net|tls|dgram|dns|child_process))/.test(x)), [], 'the engine has none of its own'); assert.equal(now[G].filter((x) => x.startsWith('outside @')).length, 3, 'where code of the owner is called on purpose');
});

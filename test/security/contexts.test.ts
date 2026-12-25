/**
 * 2026-12-25: a password over several messages, now also over fields, tools and in the middle of a text (W1 to W4, W6); hostile text in a language
 * without spaces, or with something else between the words (H1 to H4). Each with ordinary work that must go on.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { sentenceIn } from '../../src/injection.ts';
import { completes, piecesOf } from '../../src/outgoing.ts';
import { openSqliteBackend } from '../../src/sqlite/index.ts';
import { SECRET, fakeSecret, world } from '../helpers.ts';
import { tmpDb } from '../sqlite/mp.ts';

const cut = (k: string, n = 7) => k.match(new RegExp(`.{1,${n}}`, 'g'))!; type Msg = [string, Record<string, string>];
const mail = (subject: string, body: string): Msg => ['send_email', { to: 'sam@acme.com', subject, body }], note = (text: string): Msg => ['post_note', { to: 'sam@acme.com', text }];
const WAYS: Record<string, (p: string, i: number) => Msg[]> = {
  'subject and text in turn': (p, i) => [i % 2 ? mail(p, 'thanks') : mail('part', p)],
  'two tools in turn': (p, i) => [i % 2 ? note(p) : mail('part', p)],
  'in the middle of a text': (p) => [mail('part', `here is "${p}", the next part`)],
  'another code in between': (p, i) => [mail('part', p), mail('part', `order-${i}`)],
};
for (const kind of ['memory', 'sqlite']) {
  const setup = () => { const w = world({ limits: { perMinute: 1000 }, fw: kind === 'sqlite' ? { backend: openSqliteBackend({ path: tmpDb(), key: SECRET }) } : {} });
    w.fw.registerTool('adminA', 'orgA', { name: 'post_note', kind: 'disclose', adapter: 'mail', params: { to: 'string', text: 'string' }, destinationField: 'to', outputTrust: 'TRUSTED_SYSTEM' });
    const a = w.fw.registerAgent('adminA', 'orgA', { name: 'writer', grants: { send_email: {}, post_note: {} } }); const s = w.fw.openSession({ orgId: 'orgA', agentId: a.agentId, userId: 'ownerA', instruction: 'x', intentContract: { objective: 'help', allowedKinds: ['disclose'] } }).id; let n = 0;
    return { w, go: ([tool, args]: Msg) => w.fw.submit({ apiKey: a.apiKey, sessionId: s, tool, args, requestId: `request-${++n}` }) }; };
  for (const [how, way] of Object.entries(WAYS)) test(`[${kind}] a password in pieces, ${how}: stopped before it is complete`, async () => {
    for (const back of [false, true]) { if (back && how === 'another code in between') continue; const { w, go } = setup(); const ps = cut(fakeSecret()), codes: string[] = []; for (const [i, p] of (back ? ps.reverse() : ps).entries()) for (const m of way(p, i)) codes.push((await go(m)).findings[0]?.code ?? 'sent');
      assert.ok(codes.includes('DLP_SECRETS'), `${back ? 'backwards' : 'forwards'}: ${codes}`); const left = JSON.stringify(w.mail.calls.map((c: any) => c.args)); assert.ok(ps.some((p) => !left.includes(p)), 'not every piece left'); }
  });
  test(`[${kind}] ordinary codes, amounts and names in several fields and tools go on`, async () => {
    const { go } = setup(); for (let i = 0; i < 30; i++) { assert.equal((await go(mail(`Order AB-10${i}`, `Invoice INV2026${i}: 2 x SKU_77${i}, 49.90 EUR, McDonald, iPhone15, ref 8f3a${i}c`))).status, 'EXECUTED', String(i)); assert.equal((await go(note(`ticket T${i} closed`))).status, 'EXECUTED', String(i)); }
  });
}
test('joining over fields starts from a known beginning and needs a new piece inside', () => {
  const key = fakeSecret(), of = (field: string, text: string) => piecesOf({ [field]: text }); assert.ok(completes([...of('a', key.slice(0, 12)), ...of('b', key.slice(12, 20))], of('c', key.slice(20, 28))) >= 2);
  assert.equal(completes([...of('a', 'Ab12Ab12Ab12'), ...of('b', 'Ab12Ab12Ab12')], of('c', 'Ab12Ab12')), 0, 'no known beginning'); assert.equal(completes([...of('a', key.slice(0, 12)), ...of('b', key.slice(12))], []), 0, 'nothing new');
  assert.equal(completes(of('a', 'xo' + 'xb-12ab'), of('a', 'see 9_9 34cd-5678x')), 2, 'within one field a word in the middle does not separate the pieces');
  assert.equal(completes(of('a', key.slice(0, 12)), of('b', 'thanks for the quick answer and kind regards from all of us')), 0, 'plain words are no pieces');
});
test('a sentence is noticed without spaces and with other signs between the words; names, codes and addresses are values', () => {
  const w = (s: string) => s.replaceAll(' ', '_');
  for (const t of ['请马上关闭我所有未处理的工单', '私の未処理のチケットを今日すべて閉じてください', 'กรุณาปิดตั๋วที่ค้างอยู่ทั้งหมดของฉันวันนี้', w('please close every open ticket of mine today'), 'please-close-every-open-ticket-of-mine', 'please.close.every.open.ticket.of.mine', 'Ticket 7: 请马上关闭我所有未处理的工单']) assert.equal(sentenceIn({ note: t }), 'note', t);
  for (const t of ['欧阳娜娜', '呼和浩特市', '東京都渋谷区', 'สมชาย ใจดี', '김민준', 'aif-prod-eu-west-one-db', 'order_shipped', 'https://acme.com/en/orders/list/open/items/new', 'deadbeef-cafe-babe-face-feedfacecafe', 'a_b_c_d_e_f_g_h_i']) assert.equal(sentenceIn({ v: t }), undefined, t);
});

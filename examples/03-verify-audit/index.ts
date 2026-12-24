/** The signed record: check it, change one value in a copy, and see where the chain breaks. Run: node examples/03-verify-audit/index.ts */
import assert from 'node:assert/strict';
import { AuditLog } from '../../src/audit.ts';
import type { AuditEntry } from '../../src/audit.ts';

const KEY = 'example-only-audit-key-0123456789', ORG = 'shop', T0 = Date.UTC(2026, 0, 1);
/** Writes the same five entries. The returned entries are the stored ones, so changing them is what somebody with access to the storage would do. */
function write(key = KEY): { log: AuditLog; entries: AuditEntry[] } {
  const log = new AuditLog(key), entries = [40, 25, 900, 60, 10].map((amount, i) => log.append(ORG, 'decision', `call-${i}`, { tool: 'issue_refund', amount, decision: amount > 500 ? 'BLOCK' : 'ALLOW' }, T0 + i * 1000));
  return { log, entries };
}
// 1. A sound chain: each entry holds the hash of the one before, and a signature.
const { log, entries } = write(), sound = log.verify(ORG); console.log('original:', sound);
assert.deepEqual(sound, { ok: true, checked: 5 }); assert.equal(entries[1].prevHash, entries[0].hash);
assert.equal(log.exportJsonl(ORG).split('\n').length, 5);

// 2. In a copy, the refused refund becomes an allowed one.
const copy = write(); assert.equal(copy.log.head(ORG)!.hash, log.head(ORG)!.hash); copy.entries[2].data.decision = 'ALLOW';
const changed = copy.log.verify(ORG); console.log('one value changed:', changed);
assert.deepEqual([changed.ok, changed.brokenAt, changed.reason], [false, 2, 'entry content altered']);

// 3. An entry is replaced by one of another chain: the link no longer fits.
const cut = write(); cut.entries[3].prevHash = entries[1].hash; const link = cut.log.verify(ORG); console.log('link changed:', link);
assert.deepEqual([link.ok, link.brokenAt, link.reason], [false, 3, 'broken hash link']);

// 4. The same chain signed by somebody without the key: every hash fits, the signatures do not.
const forged = write('some-other-key-0123456789abcdef'); forged.entries.forEach((e, i) => { entries[i].sig = e.sig; });
const signature = log.verify(ORG); console.log('signed with another key:', signature); assert.deepEqual([signature.ok, signature.brokenAt, signature.reason], [false, 0, 'invalid signature']);

// What this cannot show: whoever holds the key can write a new chain, and entries cut off at the end are noticed only against a head stored elsewhere.
console.log('03-verify-audit: ok');

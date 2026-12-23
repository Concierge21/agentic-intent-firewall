/** Batch 2.1 / D-3: ONE signing-key rule for the library (new Firewall) and the CLI (loadSigningKey). */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Firewall } from './support/agent-client.ts';
import { loadSigningKey } from '../src/config.ts';
import { MIN_SIGNING_KEY_LENGTH, signingKeyProblem } from '../src/keys.ts';
import { SECRET } from './helpers.ts';

const lib = (k: unknown) => { try { new Firewall({ signingKey: k as any }); return true; } catch (e: any) { assert.equal(e.code, 'CONFIG'); return false; } };
const cli = (k: string) => { try { loadSigningKey({ AIF_SIGNING_KEY: k }); return true; } catch { return false; } };
const cliFile = (k: string) => { const f = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'aif-key-')), 'k'); fs.writeFileSync(f, k, { mode: 0o600 }); try { loadSigningKey({ AIF_SIGNING_KEY_FILE: f }); return true; } catch { return false; } };

const CASES: Array<[string, boolean]> = [
  ['short', false], ['0123456789abcdef', false],                                   // 16 chars: accepted by the library in Batch 2, refused now
  ['Zq7#Lm2$Pw9!Tx4%Zq7#Lm2$Pw9!Tx4', false],                                       // 31
  ['Zq7#Lm2$Pw9!Tx4%Zq7#Lm2$Pw9!Tx4%', true],                                       // 32
  ['changeme-changeme-changeme-changeme', false], ['please-replace-me-with-a-real-key-now', false], ['your-signing-key-goes-here-0123456789', false],
  ['placeholder-placeholder-placeholder-1', false], ['secretsecretsecretsecretsecretsecret', false], ['test-test-test-test-test-test-test-test', false],
  ['aifaifaifaifaifaifaifaifaifaifaifaif12', false], ['password_password_password_password_1', false], ['x'.repeat(8) + 'xxxxxxxx-0123456789abcdefghijkl', false],
  [SECRET, true], ['k'.repeat(32), true], ['bench-signing-key-0123456789abcdef', true], ['a-completely-different-signing-key-000000', true],
];

test('one rule: the library and the CLI (env and key file) accept and refuse exactly the same keys', () => {
  for (const [k, ok] of CASES) {
    assert.equal(signingKeyProblem(k) === null, ok, `rule: ${k}`);
    assert.equal(lib(k), ok, `library: ${k}`); assert.equal(cli(k), ok, `cli env: ${k}`); assert.equal(cliFile(k), ok, `cli file: ${k}`);
  }
});

test('the minimum is 32 characters, or 32 bytes for a Buffer key; a missing key is refused with CONFIG', () => {
  assert.equal(MIN_SIGNING_KEY_LENGTH, 32);
  assert.equal(lib(Buffer.alloc(31, 7)), false); assert.equal(lib(Buffer.alloc(32, 7)), true);
  for (const k of [undefined, null, '', 12345]) assert.equal(lib(k), false);
  assert.throws(() => new Firewall({ signingKey: 'x'.repeat(16) }), { code: 'CONFIG' });   // the exact D-3 case
});

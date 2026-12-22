/**
 * Encrypted backup files (finding H-4). AES-256-GCM in chunks of 1 MiB, so a file of any size is sealed with little memory.
 *   file   = header (magic, 32-byte random salt, 7-byte nonce prefix) then chunks (ciphertext + 16-byte tag)
 *   key    = HKDF-SHA256(backup key, salt): every file has its own key
 *   nonce  = prefix | chunk number (4 bytes) | last flag (1 byte): chunks cannot be reordered, dropped or cut off unnoticed
 * The backup key is NOT the signing key: somebody who may open backups cannot sign anything, and the reverse. What this does not
 * do: protect the live database, or help when the key is stored beside the backups.
 */
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes } from 'node:crypto';
import fs from 'node:fs';
import { modeTooOpen } from './platform.ts';

const MAGIC = Buffer.from('AIFBAK1\n'); const CHUNK = 1 << 20, TAG = 16, HEAD = MAGIC.length + 32 + 7;
export class SealedBackupError extends Error {}
export function readBackupKey(file: string): Buffer {
  if (modeTooOpen(fs.statSync(file).mode, 0o077)) throw new SealedBackupError(`${file} is accessible by group/others; chmod 600 it`);
  const k = Buffer.from(fs.readFileSync(file, 'utf8').trim(), 'base64'); if (k.length < 32) throw new SealedBackupError(`${file} does not hold a backup key (32 random bytes in base64)`); return k;
}
export function createBackupKey(file: string): void { const fd = fs.openSync(file, 'wx', 0o600); try { fs.writeSync(fd, randomBytes(32).toString('base64') + '\n'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); } }
export function isSealed(file: string): boolean { const fd = fs.openSync(file, 'r'); try { const b = Buffer.alloc(MAGIC.length); return fs.readSync(fd, b, 0, b.length, 0) === b.length && b.equals(MAGIC); } finally { fs.closeSync(fd); } }
const nonce = (prefix: Buffer, i: number, last: boolean) => { const b = Buffer.alloc(12); prefix.copy(b); b.writeUInt32BE(i, 7); b[11] = last ? 1 : 0; return b; };
const keyOf = (key: Buffer, salt: Buffer) => Buffer.from(hkdfSync('sha256', key, salt, 'aif-sealed-backup|v1', 32));
function readFull(fd: number, b: Buffer, pos: number): number { let n = 0; while (n < b.length) { const r = fs.readSync(fd, b, n, b.length - n, pos + n); if (!r) break; n += r; } return n; }
function writeAll(fd: number, b: Buffer): void { let n = 0; while (n < b.length) n += fs.writeSync(fd, b, n); }

/** Both write a NEW file (0600, never overwriting) and remove it again when anything goes wrong: no partial output is left behind. */
function transform(from: string, to: string, work: (input: number, size: number, output: number) => void): void {
  const i = fs.openSync(from, 'r'); let o: number | undefined;
  try { o = fs.openSync(to, 'wx', 0o600); work(i, fs.fstatSync(i).size, o); fs.fsyncSync(o); }
  catch (e) { if (o !== undefined) { fs.closeSync(o); o = undefined; fs.unlinkSync(to); } throw e; }
  finally { if (o !== undefined) fs.closeSync(o); fs.closeSync(i); }
}
export function sealFile(from: string, to: string, key: Buffer): void {
  transform(from, to, (i, size, o) => {
    const salt = randomBytes(32), prefix = randomBytes(7), head = Buffer.concat([MAGIC, salt, prefix]), k = keyOf(key, salt); writeAll(o, head);
    const n = Math.max(1, Math.ceil(size / CHUNK));
    for (let c = 0; c < n; c++) {
      const b = Buffer.alloc(Math.min(CHUNK, size - c * CHUNK)); if (readFull(i, b, c * CHUNK) !== b.length) throw new SealedBackupError('the file changed while it was being sealed');
      const e = createCipheriv('aes-256-gcm', k, nonce(prefix, c, c === n - 1)); e.setAAD(head); writeAll(o, Buffer.concat([e.update(b), e.final(), e.getAuthTag()]));
    }
  });
}
export function openSealed(from: string, to: string, key: Buffer): void {
  transform(from, to, (i, size, o) => {
    const head = Buffer.alloc(HEAD); if (readFull(i, head, 0) !== HEAD || !head.subarray(0, MAGIC.length).equals(MAGIC)) throw new SealedBackupError('not an encrypted AIF backup');
    const salt = head.subarray(MAGIC.length, MAGIC.length + 32), prefix = head.subarray(MAGIC.length + 32), k = keyOf(key, salt); const body = size - HEAD, n = Math.max(1, Math.ceil(body / (CHUNK + TAG)));
    for (let c = 0; c < n; c++) {
      const b = Buffer.alloc(Math.max(0, Math.min(CHUNK + TAG, body - c * (CHUNK + TAG)))); if (b.length < TAG || readFull(i, b, HEAD + c * (CHUNK + TAG)) !== b.length) throw new SealedBackupError('the backup is cut off');
      const d = createDecipheriv('aes-256-gcm', k, nonce(prefix, c, c === n - 1), { authTagLength: TAG }); d.setAAD(head); d.setAuthTag(b.subarray(b.length - TAG));
      try { writeAll(o, Buffer.concat([d.update(b.subarray(0, b.length - TAG)), d.final()])); } catch { throw new SealedBackupError('the backup cannot be opened: wrong backup key, or the file is damaged, cut off or changed'); }
    }
  });
}

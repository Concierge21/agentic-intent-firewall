/**
 * Worker thread that runs Argon2id with @noble/hashes 2.4.0's ASYNCHRONOUS implementation (`argon2idAsync`, verified against
 * the installed package's argon2.d.ts: (password, salt, { t, m, p, dkLen, maxmem, asyncTick }) => Promise<Uint8Array>).
 * It runs in a worker so the server's event loop never executes Argon2 at all (pure JS: ~0.25-0.8 s per hash here).
 * Every parameter is explicit (the library defaults are t = 3, m = 1 GiB, maxmem = 1 GiB: never relied upon).
 * Nothing is logged; the password buffer is zeroed after use.
 */
import { parentPort } from 'node:worker_threads';
import { argon2idAsync } from '@noble/hashes/argon2.js';

interface Job { id: number; password: Uint8Array; salt: Uint8Array; t: number; m: number; p: number; dkLen: number }
parentPort!.on('message', async (j: Job) => {
  try {
    const out = await argon2idAsync(j.password, j.salt, {
      t: j.t, m: j.m, p: j.p, dkLen: j.dkLen, version: 0x13,
      maxmem: j.m * 1024 + 1024 * 1024,        // the memory cost itself plus 1 MiB headroom: a hostile parameter cannot allocate more
      asyncTick: 50,                           // yields inside the worker; irrelevant to the server's event loop, which never runs this
    });
    parentPort!.postMessage({ id: j.id, ok: true, hash: out }, [out.buffer as ArrayBuffer]);
  } catch (e) {
    parentPort!.postMessage({ id: j.id, ok: false, error: String((e as Error)?.message ?? e).slice(0, 200) });
  } finally { j.password.fill(0); }
});

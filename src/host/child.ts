/**
 * Wrapper around every program the Host Manager starts:  child.ts <lock file> <module.ts|exec:<binary>> [args...]
 *  - holds the service's lock, so a second copy cannot run (exit code 75), even while an old one is still finishing;
 *  - ends the program when the Host Manager stops it OR disappears (IPC channel closed), so nothing is left running;
 *  - works the same on Windows, where processes cannot be asked to stop with a signal: the module's own SIGTERM handler is invoked.
 */
import { spawn } from 'node:child_process';
import { pathToFileURL } from 'node:url';
import { waitLock } from './lock.ts';

const [, , lockFile, target, ...args] = process.argv;
const lock = await waitLock(lockFile, Number(process.env.AIF_CHILD_LOCK_WAIT_MS || 15_000));
if (!lock) { process.stderr.write('another copy of this service is still running\n'); process.exit(75); }
const external = target.startsWith('exec:'); let stop: () => void; let stopping = false;
const once = (graceMs: number) => { if (stopping) return; stopping = true; setTimeout(() => process.exit(1), graceMs).unref(); stop(); };
if (external) {
  const k = spawn(target.slice(5), args, { stdio: ['ignore', 'inherit', 'inherit'], windowsHide: true });
  stop = () => { k.kill('SIGTERM'); setTimeout(() => k.kill('SIGKILL'), 2000).unref(); };
  process.on('exit', () => { try { k.kill('SIGKILL'); } catch { /* gone */ } });
  k.on('error', (e) => { process.stderr.write(`cannot start: ${e.message}\n`); process.exit(127); });
  k.on('exit', (c) => process.exit(c ?? 1));
} else {
  stop = () => { if (process.listenerCount('SIGTERM') > 0) process.emit('SIGTERM', 'SIGTERM'); else process.exit(0); };
  process.argv = [process.argv[0], target, ...args];
}
process.on('disconnect', () => { if (external) process.exit(0); once(5_000); });   // the Host Manager is gone (an external program is killed by the exit handler)
process.on('message', (m) => { if (m === 'stop') once(35_000); });  // orderly stop: the API server drains requests for up to 30 s
if (external) for (const s of ['SIGTERM', 'SIGINT'] as const) process.on(s, () => once(5_000));
else await import(pathToFileURL(target).href);

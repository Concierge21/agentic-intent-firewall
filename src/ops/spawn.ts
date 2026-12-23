import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import type { OpsBroker } from './broker.ts';
import type { OpsRole } from './matrix.ts';
import type { RunReport } from './agents.ts';
const SRC = path.resolve(import.meta.dirname, '..');
export const agentArgs = (): string[] => ['--permission', `--allow-fs-read=${SRC}/*`, '--no-warnings', path.join(SRC, 'ops/agent-main.ts')];
/** The program in a network of its own, with nothing in it: no internet, no other service of this computer. The broker's socket is a file and still works. */
const UNSHARE = ['/usr/bin/unshare', '/bin/unshare'].find((x) => fs.existsSync(x)); let can: boolean | undefined;
export const noNetwork = (): string[] => {
  can ??= process.platform === 'linux' && !!UNSHARE && spawnSync(UNSHARE, ['-rn', 'true'], { env: {} }).status === 0;
  if (!can) throw new Error('NETWORK_NOT_ISOLATED: this computer cannot start an agent without network, so it is not started'); return [UNSHARE!, '-rn'];
};
/** One bounded run of one agent in its own process: empty environment, credentials on stdin, credentials ended afterwards. */
export async function runAgentProcess(b: OpsBroker, sock: string, role: OpsRole, x: { step?: 'readiness'; input?: unknown; timeoutMs?: number } = {}): Promise<RunReport> {
  const cred = b.startRun(role);
  try {
    return await new Promise((res, rej) => {
      const [cmd, ...pre] = noNetwork(), p = spawn(cmd, [...pre, process.execPath, ...agentArgs()], { env: {}, cwd: SRC, stdio: ['pipe', 'pipe', 'pipe'] }); let out = '', err = ''; const t = setTimeout(() => p.kill('SIGKILL'), x.timeoutMs ?? 20 * 60_000);
      p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { err += d; }); p.on('error', rej); p.stdin.on('error', () => { /* it ended early: 'close' reports it */ });
      p.on('close', (code) => { clearTimeout(t); if (code !== 0) return rej(new Error(`${role} agent exited ${code}: ${err.slice(0, 300)}`)); try { res(JSON.parse(out)); } catch { rej(new Error(`${role} agent: unreadable report`)); } });
      p.stdin.end(JSON.stringify({ role, step: x.step, sock, input: x.input, cred: { ticket: cred.ticket, sessionId: cred.sessionId, privatePem: cred.privatePem } }));
    });
  } finally { b.endRun(role); }
}

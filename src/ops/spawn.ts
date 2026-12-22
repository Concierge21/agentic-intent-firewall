import path from 'node:path';
import { spawn } from 'node:child_process';
import type { OpsBroker } from './broker.ts';
import type { OpsRole } from './matrix.ts';
import type { RunReport } from './agents.ts';
const SRC = path.resolve(import.meta.dirname, '..');
export const agentArgs = (): string[] => ['--permission', `--allow-fs-read=${SRC}/*`, '--no-warnings', path.join(SRC, 'ops/agent-main.ts')];
/** One bounded run of one agent in its own process: empty environment, credentials on stdin, key invalidated afterwards. */
export async function runAgentProcess(b: OpsBroker, sock: string, role: OpsRole, x: { step?: 'readiness'; input?: unknown; timeoutMs?: number } = {}): Promise<RunReport> {
  const cred = b.startRun(role);
  try {
    return await new Promise((res, rej) => {
      const p = spawn(process.execPath, agentArgs(), { env: {}, cwd: SRC, stdio: ['pipe', 'pipe', 'pipe'] }); let out = '', err = ''; const t = setTimeout(() => p.kill('SIGKILL'), x.timeoutMs ?? 20 * 60_000);
      p.stdout.on('data', (d) => { out += d; }); p.stderr.on('data', (d) => { err += d; }); p.on('error', rej);
      p.on('close', (code) => { clearTimeout(t); if (code !== 0) return rej(new Error(`${role} agent exited ${code}: ${err.slice(0, 300)}`)); try { res(JSON.parse(out)); } catch { rej(new Error(`${role} agent: unreadable report`)); } });
      p.stdin.end(JSON.stringify({ role, step: x.step, sock, input: x.input, cred: { apiKey: cred.apiKey, sessionId: cred.sessionId, privatePem: cred.privatePem } }));
    });
  } finally { b.endRun(role); }
}

/**
 * Connector host: the program inside the closed room (src/connectors/sandbox.ts). It holds no credential and has no network; all it can do
 * is answer calls and ask AIF, by name, for the requests the owner configured. It imports only Node's own modules: it is the only
 * AIF file visible in there. Everything it says is treated as untrusted by src/connectors/host.ts.
 *
 * A connector module exports:  execute(tool, args, { request, idempotencyKey }) -> result
 *   request(name, body?) -> { status, body }      `body` is used only where the owner configured body 'free'
 *   throw an error with rejected = true when nothing happened outside (AIF checks that against what was really sent)
 */
import fs from 'node:fs';
import os from 'node:os';
const [kind, entry] = process.argv.slice(2);
const write = process.stdout.write.bind(process.stdout); const say = (m: unknown) => { write(JSON.stringify(m) + '\n'); };
const waiting = new Map<number, (m: any) => void>(); let n = 0;
type Ctx = { idempotencyKey?: string; requests: string[]; request: (name: string, body?: unknown) => Promise<{ status: number; body: string }> };
const http = async (_tool: string, _args: unknown, c: Ctx): Promise<unknown> => {
  const r = await c.request(c.requests[0]);
  if (r.status >= 400 && r.status < 500) throw Object.assign(new Error(`provider refused (${r.status})`), { rejected: true });
  if (r.status < 200 || r.status >= 300) throw new Error(`provider error ${r.status}`);
  if (!r.body) return { ok: true, status: r.status };
  let j: unknown; try { j = JSON.parse(r.body); } catch { return { status: r.status, text: r.body.slice(0, 20_000) }; }
  return j !== null && typeof j === 'object' ? j : { value: j };
};
const facts = () => { const s: Record<string, string> = {}; try { for (const l of fs.readFileSync('/proc/self/status', 'utf8').split('\n')) { const [k, v] = l.split(':\t'); if (['Uid', 'CapEff', 'CapBnd', 'NoNewPrivs'].includes(k)) s[k] = v.trim(); } } catch { /* reported as missing */ } return { ...s, interfaces: Object.keys(os.networkInterfaces()) }; };
say({ t: 'room', facts: facts() });                                    // before any foreign code is loaded
let execute: (tool: string, args: unknown, c: Ctx) => unknown = http as any;
if (kind === 'module') { console.log = console.info = console.debug = console.error; const m = await import(entry); execute = m.execute ?? m.default?.execute; if (typeof execute !== 'function') throw new Error('the module exports no execute function'); }
let buf = ''; process.stdin.setEncoding('utf8');
process.stdin.on('data', (d: string) => { buf += d; let i; while ((i = buf.indexOf('\n')) >= 0) { const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); if (m.t === 'response') { waiting.get(m.n)?.(m); waiting.delete(m.n); } else if (m.t === 'call') void call(m); } });
process.stdin.on('end', () => process.exit(0));
async function call(m: any): Promise<void> {
  const request = (name: string, body?: unknown) => new Promise<{ status: number; body: string }>((ok, no) => { const k = ++n; waiting.set(k, (r) => (r.error ? no(new Error(r.error)) : ok({ status: r.status, body: r.body }))); say({ t: 'request', id: m.id, n: k, name, body }); });
  try { say({ t: 'done', id: m.id, result: (await execute(m.tool, m.args, { request, requests: m.requests, idempotencyKey: m.idempotencyKey })) ?? null }); }
  catch (e) { say({ t: 'failed', id: m.id, rejected: (e as any)?.rejected === true, message: String((e as Error)?.message ?? e).slice(0, 300) }); }
}
say({ t: 'ready' });

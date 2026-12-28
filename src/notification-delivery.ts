/**
 * The one place that puts a notice on the wire (R01, R02 of the NTF-1 review). The webhook of an organization and the alerts of
 * the Host Manager both send through `attempt`, one attempt at a time.
 *
 * It takes finished bytes and checks them itself: only a complete notice or a complete alert of src/notification-boundary.ts goes
 * out, whoever calls. An approval, an argument or a text of somebody's own is refused here, also when the caller forgot the
 * boundary. The caller cannot add a header either.
 *
 * Where it goes: the owner writes the address down; the address it stands for is looked up once, every answer has to be allowed,
 * and the connection goes to exactly that answer. Allowed: public addresses; this computer, when the owner wrote 127.0.0.1, [::1]
 * or localhost; the private network only with `allowPrivateNetwork`. Link-local and cloud metadata addresses never.
 * A redirect is an answer, not an instruction: it is not followed, so neither the notice nor its signature reaches a second place.
 *
 * What it says afterwards: `reached` is false only while no connection stood, so nothing can have arrived. After that an error or
 * a time limit leaves it open whether the receiver has the notice.
 */
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { createHmac } from 'node:crypto';
import { linkLocal, privateV4, privateV6 } from './dlp.ts';
import { withPermit } from './netguard.ts';
import { checkOutgoing } from './notification-boundary.ts';
import type { NotifyResult } from './notification-boundary.ts';

export type Lookup = (host: string) => Promise<Array<{ address: string; family: number }>>;
export interface Destination {
  url: string; /** signs the notice; the receiver knows it too */ secret: string;
  /** the receiver stands in the owner's own network (10.x, 172.16-31.x, 192.168.x, fd00::) */ allowPrivateNetwork?: boolean;
  /** certificate authority of the owner's own network, instead of the public ones */ ca?: string;
  /** Tests only: takes the place of the connection. Then no address is looked up. */ fetchImpl?: typeof fetch; lookup?: Lookup;
}
export type AttemptResult = Omit<NotifyResult, 'attempts'> & { /** false: nothing can have arrived */ reached: boolean };
const LOCAL = new Set(['127.0.0.1', '[::1]', 'localhost']);
/** What an address may look like at all. Nothing is looked up here. */
export function addressProblem(raw: unknown): string | undefined {
  let u: URL | undefined; try { u = new URL(String(raw)); } catch { /* below; the address is not repeated */ }
  return !u || u.username || u.password || (u.protocol !== 'https:' && !(u.protocol === 'http:' && LOCAL.has(u.hostname))) ? 'needs an https address without a password in it (http only on this computer)' : undefined;
}
const loopback = (a: string) => (a.includes(':') ? a === '::1' : a.startsWith('127.') && net.isIPv4(a));
/** May the notice go to this address? `local`: the owner wrote down this computer. */
export function addressAllowed(a: string, local: boolean, allowPrivateNetwork: boolean): boolean {
  if (!net.isIP(a)) return false; if (local) return loopback(a);
  if (!(a.includes(':') ? privateV6(a) : privateV4(a))) return true;
  if (!allowPrivateNetwork || linkLocal(a) || loopback(a)) return false;
  return a.includes(':') ? /^f[cd]/i.test(a) : /^(10|192\.168|172\.(1[6-9]|2\d|3[01])|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\./.test(a);
}
const answers: Lookup = async (h) => dns.promises.lookup(h, { all: true, verbatim: true });
const notSent = (code: 'DESTINATION' | 'NOT_SENT' | 'REFUSED'): AttemptResult => ({ delivered: false, code, reached: false });
function answered(status: number): AttemptResult {
  const x = { httpStatus: status, reached: true }; if (status >= 200 && status < 300) return { delivered: true, code: 'DELIVERED', ...x };
  return { delivered: false, code: status >= 300 && status < 400 ? 'REDIRECT' : 'HTTP_STATUS', ...x };
}
export const MAX_ATTEMPT_MS = 30_000;
/** One attempt. Never throws, and is over after `timeoutMs` at the latest, looking up the address included. Whatever the answer says beyond its status is not read. */
export async function attempt(body: string, to: Destination, o: { timeoutMs: number; attempt?: number }): Promise<AttemptResult> {
  let deliveryId: string | undefined; try { deliveryId = checkOutgoing(body); } catch { return notSent('REFUSED'); }
  if (addressProblem(to.url)) return notSent('DESTINATION');
  const url = new URL(to.url), ms = Number.isInteger(o.timeoutMs) && o.timeoutMs > 0 ? Math.min(o.timeoutMs, MAX_ATTEMPT_MS) : MAX_ATTEMPT_MS;
  const headers: Record<string, string> = { 'content-type': 'application/json', 'x-aif-signature': 'sha256=' + createHmac('sha256', to.secret).update(body).digest('hex'), ...(deliveryId ? { 'x-aif-delivery-id': deliveryId } : {}), ...(o.attempt ? { 'x-aif-delivery-attempt': String(Math.trunc(o.attempt)) } : {}) };
  if (to.fetchImpl) {
    try { return answered((await to.fetchImpl(to.url, { method: 'POST', redirect: 'error', headers, body, signal: AbortSignal.timeout(ms) })).status); }
    catch (e) { return { delivered: false, code: (e as Error)?.name === 'TimeoutError' ? 'TIMEOUT' : 'NETWORK', reached: true }; }          // the message of the error may contain the address: it is not kept
  }
  const host = url.hostname.replace(/^\[|\]$/g, ''), secure = url.protocol === 'https:';
  return new Promise<AttemptResult>((ok) => {
    let reached = false, over = false, req: http.ClientRequest | undefined;
    const end = (r: AttemptResult) => { if (over) return; over = true; clearTimeout(timer); ok(r); req?.destroy(); };
    const timer = setTimeout(() => end(reached ? { delivered: false, code: 'TIMEOUT', reached } : notSent('NOT_SENT')), ms);
    const broke = () => end(reached ? { delivered: false, code: 'NETWORK', reached } : notSent('NOT_SENT'));
    void (async () => {
      const lit = net.isIP(host), found = lit ? [{ address: host, family: lit }] : await (to.lookup ?? answers)(host); if (over) return;
      if (!found.length || !found.every((a) => addressAllowed(a.address, LOCAL.has(url.hostname), to.allowPrivateNetwork === true))) return end(notSent('DESTINATION'));
      const { address, family } = found[0];
      req = withPermit(url.hostname, Number(url.port || (secure ? 443 : 80)), () => (secure ? https : http).request(url, {
        method: 'POST', agent: false, headers: { ...headers, 'content-length': String(Buffer.byteLength(body)) }, rejectUnauthorized: true, ...(to.ca ? { ca: to.ca } : {}), ...(secure && !lit ? { servername: host } : {}),
        lookup: (_h: string, lo: any, cb: (e: Error | null, a: any, f?: number) => void) => (lo?.all ? cb(null, found) : cb(null, address, family)),      // only what was checked
      } as https.RequestOptions, (r) => { r.on('error', () => { /* the status is known */ }); end(answered(r.statusCode ?? 0)); }));
      req.on('socket', (s) => s.once(secure ? 'secureConnect' : 'connect', () => { reached = true; })); req.on('error', broke); req.on('close', broke); req.end(body);
    })().catch(broke);
  });
}

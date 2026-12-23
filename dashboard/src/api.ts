/**
 * Batch 7.2: client for the EXISTING AIF HTTP API, reached through the dashboard server's same-origin proxy (/v1/*).
 * - The admin token is held in this module's memory only: never in localStorage, sessionStorage, cookies, the URL or logs.
 *   Reloading the page signs the user out of the dashboard (the server-side token stays valid until logout/expiry).
 * - The only non-GET requests this client can send are login, logout and (Batch 7.4) one approval decision route,
 *   POST /v1/approvals/apr_<16 hex>/decision (enforced here AND by the proxy).
 * - Every request has a timeout; failures are classified so the UI can show DISCONNECTED / ERROR / UNAVAILABLE honestly.
 */
export type FailKind = 'unauthorized' | 'forbidden' | 'not_found' | 'rate_limited' | 'unavailable' | 'server' | 'timeout' | 'network' | 'invalid';
export class ApiError extends Error {
  kind: FailKind; status?: number; code?: string;
  // explicit fields (no constructor parameter properties) so Node's type-stripping test runner can load this module (Batch 7.4 unit tests)
  constructor(kind: FailKind, message: string, status?: number, code?: string) { super(message); this.kind = kind; this.status = status; this.code = code; }
}

let token: string | null = null;
export const hasToken = () => token !== null;
export const clearToken = () => { token = null; };

const ALLOWED_POST = new Set(['/v1/auth/login', '/v1/auth/logout', '/v1/auth/second-factor/start', '/v1/auth/second-factor/confirm', '/v1/auth/second-factor/remove']);
/** Batch 7.4: the single write route (a human approval decision). */
export const DECISION_PATH = /^\/v1\/approvals\/apr_[0-9a-f]{16}\/decision$/;
export const postAllowed = (path: string) => ALLOWED_POST.has(path) || DECISION_PATH.test(path);
export const DEFAULT_TIMEOUT_MS = 10_000;
/** Longer than the dashboard server's 15 s upstream timeout, so a slow backend surfaces as the proxy's 504 rather than a client abort. */
export const DECISION_TIMEOUT_MS = 20_000;

async function request(method: 'GET' | 'POST', path: string, body?: unknown, timeoutMs = DEFAULT_TIMEOUT_MS): Promise<unknown> {
  if (!path.startsWith('/v1/')) throw new ApiError('invalid', 'refusing a non-API path');
  if (method !== 'GET' && !postAllowed(path)) throw new ApiError('invalid', 'this request is not allowed from the dashboard');
  const headers: Record<string, string> = { accept: 'application/json' };
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token && path !== '/v1/auth/login') headers.authorization = `Bearer ${token}`;
  const ctl = new AbortController(); const timer = setTimeout(() => ctl.abort(), timeoutMs);
  let res: Response;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), signal: ctl.signal,
      cache: 'no-store', credentials: 'same-origin',   // host runtime v1: carries only the device pairing cookie, which the front door checks and never passes on; AIF uses the bearer token
      redirect: 'error', referrerPolicy: 'no-referrer' });
  } catch (e) {
    throw ctl.signal.aborted ? new ApiError('timeout', `no answer within ${Math.round(timeoutMs / 1000)}s`) : new ApiError('network', 'the dashboard server or AIF backend cannot be reached');
  } finally { clearTimeout(timer); }
  let json: any;
  try { json = await res.json(); } catch { throw new ApiError(res.ok ? 'invalid' : statusKind(res.status), res.ok ? 'response was not valid JSON' : `HTTP ${res.status}`, res.status); }
  if (!res.ok || !json || json.ok !== true) {
    const code = typeof json?.error?.code === 'string' ? json.error.code : undefined;
    const msg = typeof json?.error?.message === 'string' ? json.error.message.slice(0, 200) : `HTTP ${res.status}`;
    if (res.ok) throw new ApiError('invalid', 'response envelope is not {ok:true,data}', res.status);
    throw new ApiError(statusKind(res.status), msg, res.status, code);
  }
  if (!('data' in json)) throw new ApiError('invalid', 'response has no data field', res.status);
  return json.data;
}
function statusKind(s: number): FailKind {
  if (s === 401) return 'unauthorized'; if (s === 403) return 'forbidden'; if (s === 404) return 'not_found';
  if (s === 429) return 'rate_limited'; if (s === 502 || s === 503 || s === 504) return 'unavailable'; return 'server';
}

export const get = (path: string, timeoutMs?: number) => request('GET', path, undefined, timeoutMs);

/** Logs in with the existing administrator login. Returns the token's expiry; the token itself never leaves this module. */
export async function login(orgId: string, userId: string, password: string, code = ''): Promise<{ expiresAt?: number }> {
  token = null;
  const d: any = await request('POST', '/v1/auth/login', { orgId, userId, password, ...(code ? { code } : {}) });
  if (!d || typeof d.token !== 'string' || !/^aift\.[A-Za-z0-9_.-]{10,300}$/.test(d.token)) throw new ApiError('invalid', 'login response did not contain a valid token');
  token = d.token;
  return { expiresAt: typeof d.expiresAt === 'number' ? d.expiresAt : undefined };
}
/**
 * Batch 7.4: one approval decision, bound to the reviewed record (expectedBindingHash). Sent ONCE; never retried
 * automatically (a retry after an uncertain outcome could act on a decision the user has not seen the result of).
 */
export async function decide(approvalId: string, decision: 'APPROVED' | 'REJECTED', expectedBindingHash: string, reason: string, password?: string, code?: string): Promise<unknown> {
  if (!/^apr_[0-9a-f]{16}$/.test(approvalId)) throw new ApiError('invalid', 'invalid approval id');
  if (decision !== 'APPROVED' && decision !== 'REJECTED') throw new ApiError('invalid', 'invalid decision');
  if (!/^[0-9a-f]{64}$/.test(expectedBindingHash)) throw new ApiError('invalid', 'invalid binding hash');
  const body: Record<string, string> = { decision, expectedBindingHash }; if (reason) body.reason = reason.slice(0, 1000); if (password) body.password = password; if (code) body.code = code;
  return request('POST', `/v1/approvals/${approvalId}/decision`, body, DECISION_TIMEOUT_MS);
}
/** The caller's own second factor. Sent once, never retried. */
export const secondFactor = (step: 'start' | 'remove', password: string, code: string) => request('POST', `/v1/auth/second-factor/${step}`, { confirmPassword: password, ...(code ? { confirmCode: code } : {}) }, DECISION_TIMEOUT_MS);
export const confirmSecondFactor = (code: string) => request('POST', '/v1/auth/second-factor/confirm', { code }, DECISION_TIMEOUT_MS);
export async function logout(): Promise<void> {
  try { if (token) await request('POST', '/v1/auth/logout'); } finally { token = null; }
}

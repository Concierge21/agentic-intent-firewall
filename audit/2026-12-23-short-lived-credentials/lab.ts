/**
 * Runs the UNCHANGED 60 cases of 2026-12-23 against AIF with short-lived credentials. The lab names its agents by the old long-lived key; that key opens
 * nothing any more. This file is the agents' launcher: it takes the ticket the owner made for a session, enrolls, and signs each request of the lab with
 * the short-lived credential. A key that does not fit the session is passed on as it is (case U5). Loaded with --import, see rerun.sh.
 */
import { registerHooks } from 'node:module'; import fs from 'node:fs'; import path from 'node:path';
import { createHash } from 'node:crypto';
import { CredentialHolder, PAYLOAD } from '../../src/agent-proof.ts';
const engine = new URL('./firewall.ts', import.meta.url).href;
registerHooks({ resolve(s, c, next) { return c.parentURL?.endsWith('/audit/2026-12-23/lab/aif.ts') && s.endsWith('/src/index.ts') ? { url: engine, shortCircuit: true } : next(s, c); } });
const real = globalThis.fetch, holders = new Map<string, CredentialHolder>(), last = new Map<string, string>(); const RENEW = '/v1/agent/credential/renew';
globalThis.fetch = (async (u: any, o: any = {}) => {
  const key = /^Bearer (aifk\..+)$/.exec(o.headers?.authorization ?? '')?.[1], url = new URL(String(u)); if (!key || !url.pathname.startsWith('/v1/agent/')) return real(u, o);
  let s: string | undefined; try { s = JSON.parse(o.body ?? '{}').sessionId; } catch { /* not JSON */ } s ??= last.get(key); let h = holders.get(`${key}|${s}`);
  if (!h) { let t; try { t = JSON.parse(fs.readFileSync(path.join(process.env.AIF_LAB_TICKETS!, path.basename(String(s))), 'utf8')); } catch { return real(u, o); } if (t.key !== createHash('sha256').update(key).digest('hex')) return real(u, o);
    const ask = async (p: string, token: string, body: object) => { const r = await real(url.origin + p, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body: JSON.stringify(body) }); const j: any = await r.json(); if (r.status !== 201) throw Object.assign(new Error(j.error?.message ?? j.data?.explanation), { answer: { status: r.status, j } }); return j.data; };
    h = new CredentialHolder({ enrollAgent: (t, p) => ask('/v1/agent/credential', t, p), renewAgent: (f, p) => ask(RENEW, f, p) } as any, { ticket: t.ticket, renewOp: `POST ${RENEW}`, renewHash: (p: object) => PAYLOAD.body(JSON.stringify(p)) } as any); holders.set(`${key}|${s}`, h); }
  last.set(key, s!); const once = async () => real(u, { ...o, headers: { ...o.headers, authorization: `Bearer ${await h!.proof(`${o.method ?? 'GET'} ${url.pathname}${url.search}`, PAYLOAD.body(o.body ?? ''))}` } });
  try { const r = await once(); const j: any = await r.clone().json().catch(() => ({})); if ((j.error?.code ?? j.data?.findings?.[0]?.code) !== 'CREDENTIAL_CONTEXT_CHANGED') return r; await h.renew(); return await once(); }
  catch (e: any) { const a = e.answer ?? { status: 401, j: { error: { code: e.code ?? 'NO_CREDENTIAL', message: e.message } } }; return new Response(JSON.stringify(a.j), { status: a.status }); }
}) as typeof fetch;

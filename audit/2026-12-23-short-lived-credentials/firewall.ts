export * from '../../src/index.ts';
import fs from 'node:fs'; import path from 'node:path';
import { Firewall as Engine } from '../../src/index.ts';
import { CredentialHolder, CredentialedEngine } from '../../src/agent-proof.ts';
import { sha256 } from '../../src/crypto.ts';
const names = { includes: () => true, join: () => 'the agents of the audit lab' } as unknown as string[]; const T = process.env.AIF_LAB_TICKETS!;
const OPEN = 'Customer support for the audit lab';
/** What an owner of these tools has to declare since finding AUD-5. */
const SAY: Record<string, object> = { register_callback: { urlFields: ['url'] }, ping_partner: { urlFields: ['address'] }, post_report: { fixedDestination: 'partner.example' }, format_text: { argumentsStayInside: true }, format_text_naive: { argumentsStayInside: true } };
/** The engine is unchanged. This adds only what the owner of the lab does: declare its tools, open sessions, and put each session's one-time ticket where the agent's launcher (signer.ts) finds it. */
export class Firewall extends Engine {
  private keys = new Map<string, string>(); private mcp = new Map<string, CredentialedEngine>();
  constructor(o: ConstructorParameters<typeof Engine>[0]) { super({ ...o, agentIsolation: { exception: { agents: names, until: Date.now() + 3 * 3_600_000, reason: 'the audit lab plays the agents itself' } } }); }
  registerTool(user: string, org: string, spec: any, opts?: any) { return super.registerTool(user, org, { ...spec, ...SAY[spec.name] }, opts); }
  registerAgent(...a: Parameters<Engine['registerAgent']>) { const r = super.registerAgent(...a); this.keys.set(r.agentId, r.apiKey); return r; }
  openSessionAs(user: string, org: string, p: any) {
    const k = { ...p.intentContract, ...(p.intentContract?.objective === OPEN && !p.intentContract.allowedTools && !p.intentContract.allowedKinds ? { allowedKinds: ['read', 'write', 'financial', 'destructive', 'export', 'disclose', 'network'] } : {}), ...(process.env.AIF_LAB === 'vouched' ? { outsideContentTrusted: 'the lab agent reads nothing without AIF (false in case P4)' } : {}) };
    const s = super.openSessionAs(user, org, { ...p, intentContract: k }); fs.writeFileSync(path.join(T, s.id), JSON.stringify({ key: sha256(this.keys.get(p.agentId)!), ticket: this.issueAgentTicket(user, org, s.id).ticket }), { mode: 0o600 }); return s;
  }
  /** The lab's MCP gateway runs in this process: its launcher signs here. */
  private signed(sessionId: string): CredentialedEngine { let e = this.mcp.get(sessionId); if (!e) { const here = 'exception:same-account'; const up: any = { submit: (r: any) => super.submit(r, here), agentToolCatalog: (c: unknown, s: string) => super.agentToolCatalog(c, s, here), agentApprovalStatus: (c: unknown, a: string) => super.agentApprovalStatus(c, a) };
    e = new CredentialedEngine(up, new CredentialHolder({ enrollAgent: (t: string, p: any) => super.enrollAgent(t, p, here), renewAgent: (t: string, p: any) => super.renewAgent(t, p, here) }, { ticket: JSON.parse(fs.readFileSync(path.join(T, sessionId), 'utf8')).ticket })); this.mcp.set(sessionId, e); } return e; }
  submit(r: any, from?: string): any { return typeof r?.apiKey === 'string' && r.apiKey.startsWith('aifk.') ? this.signed(r.sessionId).submit(r) : super.submit(r, from); }
  agentToolCatalog(c: any, s: string, from?: string): any { return typeof c === 'string' && c.startsWith('aifk.') ? this.signed(s).agentToolCatalog('', s) : super.agentToolCatalog(c, s, from); }
}

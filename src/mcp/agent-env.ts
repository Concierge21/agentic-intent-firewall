/** Which agent an MCP entry point speaks for. A ticket; or, only while AIF still accepts old keys for a migration, key and session. */
import { readPrivate } from '../agent-room/config.ts';
export function agentFromEnv(e: NodeJS.ProcessEnv, who: string): { ticket: string; sessionId?: string } {
  const one = (name: string) => (e[`${name}_FILE`] ? readPrivate(e[`${name}_FILE`]!) : e[name]);
  const ticket = one('AIF_AGENT_TICKET'); if (ticket) return { ticket };
  const key = one('AIF_AGENT_KEY'), sessionId = one('AIF_SESSION_ID'); if (key && sessionId) { process.stderr.write(`${who}: WARNING: a long-lived agent key is used to sign in. It works only during AIF's migration period; use AIF_AGENT_TICKET_FILE\n`); return { ticket: key, sessionId }; }
  process.stderr.write(`${who}: missing AIF_AGENT_TICKET_FILE\n`); process.exit(2);
}

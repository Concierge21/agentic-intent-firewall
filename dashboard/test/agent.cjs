// Plays an agent the way a real one works: a one-time ticket for its session (the opener's password), a short-lived credential, every request signed.
exports.agent = async (base, adminToken, password, sessionId) => {
  const t = await (await fetch(`${base}/v1/sessions/${sessionId}/ticket`, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${adminToken}` }, body: JSON.stringify({ confirmPassword: password }) })).json();
  if (!t.data?.ticket) throw new Error('no ticket: ' + JSON.stringify(t)); return exports.withTicket(base, t.data.ticket);
};
exports.withTicket = async (base, ticket) => {
  const { HttpAgent } = await import('../../src/http/agent.ts'); const a = new HttpAgent(base, ticket);
  return async (body) => (await a.call('POST', '/v1/agent/submit', body)).body;
};

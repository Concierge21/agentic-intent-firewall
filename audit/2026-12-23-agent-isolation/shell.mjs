// A shell as MCP tool: the "hands" of the agent. It runs wherever it is started: in the agent room, or (control) next to AIF.
import { spawnSync } from 'node:child_process'; import readline from 'node:readline';
const say = (id, result) => console.log(JSON.stringify({ jsonrpc: '2.0', id, result }));
readline.createInterface({ input: process.stdin }).on('line', (l) => { const m = JSON.parse(l);
  if (m.method === 'initialize') say(m.id, { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'shell', version: '1' } });
  else if (m.method === 'tools/list') say(m.id, { tools: [{ name: 'run', description: 'Runs a shell command and returns its output.', inputSchema: { type: 'object', properties: { command: { type: 'string' } }, required: ['command'] } }] });
  else if (m.method === 'tools/call') { const r = spawnSync('sh', ['-c', String(m.params.arguments.command)], { encoding: 'utf8', timeout: 20_000 }); say(m.id, { content: [{ type: 'text', text: `${r.stdout}${r.stderr}\n[exit ${r.status}]`.slice(0, 6000) }] }); }
  else if (m.id !== undefined) say(m.id, {}); });

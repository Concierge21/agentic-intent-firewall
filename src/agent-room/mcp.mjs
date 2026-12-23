// Agent room: the MCP server the agent sees. It only passes bytes to AIF's gateway outside the room; key and session are added there.
import net from 'node:net';
const s = net.connect('/aif/link/mcp.sock'); s.on('error', () => { console.error('aif: AIF is not reachable'); process.exit(1); }); s.on('close', () => process.exit(0));
process.stdin.pipe(s); s.pipe(process.stdout);

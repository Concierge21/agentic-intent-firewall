// Agent room: first program under the agent's account. Connects the room's own loopback to the launcher's filter (when addresses are allowed),
// then runs the agent. It holds nothing secret: an agent that stops or replaces it gains nothing.
import { spawn } from 'node:child_process'; import fs from 'node:fs'; import net from 'node:net'; import os from 'node:os';
const [command, ...args] = process.argv.slice(2);
if (fs.existsSync('/aif/link/net.sock')) await new Promise((ok) => net.createServer({ allowHalfOpen: true }, (c) => { const u = net.connect({ path: '/aif/link/net.sock', allowHalfOpen: true }); const end = () => { c.destroy(); u.destroy(); }; c.on('error', end); u.on('error', end); c.pipe(u); u.pipe(c); }).listen(3128, '127.0.0.1', ok));
// Nothing of the agent runs before AIF has looked at this room from outside and said so
await new Promise((ok) => { const g = net.connect('/aif/link/gate.sock'); g.on('error', () => process.exit(125)); g.on('close', () => process.exit(125)); g.on('data', (d) => { if (String(d) === 'go\n') { g.removeAllListeners('close'); g.end(); ok(); } else process.exit(125); }); });
const k = spawn(command, args, { stdio: 'inherit' });
k.on('error', (e) => { console.error(`aif-room: ${command} could not be started: ${e.code}`); process.exit(127); }); k.on('exit', (code, sig) => process.exit(sig ? 128 + (os.constants.signals[sig] ?? 0) : code));
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => k.kill(s));

/**
 * The gate of one agent room, under an account of its own: neither AIF's nor the agent's nor root. It is what the agent talks to, so it can do little: it has one
 * open connection to the engine (it cannot open a second one), the ticket of this agent, and the password for the listed hosts. It sees no file of AIF.
 */
import fs from 'node:fs';
import net from 'node:net';
import { EngineClient } from '../owner/client.ts';
import { openGate } from '../agent-room/launch.ts';
import type { Gate, GateMaterial } from '../agent-room/launch.ts';

const link = process.argv[2], tell = (m: object) => { process.send?.(m); }; const socket = new net.Socket({ fd: 4, readable: true, writable: true }); let gate: Gate | undefined;
socket.on('close', () => tell({ t: 'gone' }));
process.on('disconnect', () => process.exit(0)); process.on('uncaughtException', (e) => { tell({ t: 'gone', why: e.message }); process.exit(1); });
process.on('message', (m: any) => {
  if (m?.t === 'open' && !gate) void openGate(m.m as GateMaterial, new EngineClient('', { socket }), link, { own: (p) => fs.chmodSync(p, 0o666), kill: () => tell({ t: 'refused', why: gate?.why() ?? '' }), say: (s) => process.stderr.write(`aif-room: ${s}\n`) })
    .then((g) => { gate = g; tell({ t: 'ready' }); }, (e) => tell({ t: 'gone', why: (e as Error).message }));
  else if (m?.t === 'room' && Number.isSafeInteger(m.pid)) gate?.room(m.pid);
});
tell({ t: 'hello' });

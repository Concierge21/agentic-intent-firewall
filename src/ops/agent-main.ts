/**
 * Platform v1: one internal agent in its own process. Started by src/ops/spawn.ts with Node's permission model: it may read
 * only its own source files; it may not write files, start processes, load native add-ons or start workers. It gets its
 * credentials on stdin and talks to the broker's socket. (Node 22's permission model does not restrict the network, and Node
 * documents it as a seat belt against trusted code, not a sandbox for hostile code: use sandbox/ or a container for that.)
 */
import { AGENTS, backupReadiness } from './agents.ts';
import { socketClient } from './client.ts';
let raw = ''; process.stdin.setEncoding('utf8'); for await (const d of process.stdin) raw += d;
const { role, step, sock, cred, input } = JSON.parse(raw); const c = await socketClient(sock, cred);
const report = step === 'readiness' ? await backupReadiness(c) : await (AGENTS as any)[role](c, input ?? {});
process.stdout.write(JSON.stringify(report)); c.close();

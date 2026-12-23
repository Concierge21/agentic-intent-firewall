#!/usr/bin/env node
/**
 * AIF inside its boundary. Linux, as root (docs/platform/BOUNDARY.md).
 *   node src/boundary/main.ts start <boundary.json>                              starts AIF and keeps it; ends when AIF ends
 *   node src/boundary/main.ts agent <boundary.json> <agent.json> [-- command]    runs one agent in a closed room
 *   node src/boundary/main.ts cli   <boundary.json> <command> [options]          AIF's administration (src/cli.ts), for example: cli <file> bootstrap --org ...
 */
import path from 'node:path';
import { loadBoundary } from './config.ts';
import { keep, runInside } from './keeper.ts';
import { runAgent } from './agent.ts';
import { unprotectDestinations } from './net.ts';

const [cmd, file, ...rest] = process.argv.slice(2); const say = (o: object) => process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), ...o }) + '\n');
if (!cmd || !file) { console.error('usage: main.ts start <boundary.json> | agent <boundary.json> <agent.json> [-- command] | cli <boundary.json> <command> [options] | open-destinations <boundary.json>'); process.exit(2); }
try {
  const at = path.resolve(file), c = loadBoundary(at);
  if (cmd === 'start') { const k = await keep(c, { say }); for (const s of ['SIGTERM', 'SIGINT', 'SIGHUP'] as const) process.on(s, k.stop); process.exit(await k.exit); }
  else if (cmd === 'cli') process.exit(runInside(c, 'src/cli.ts', rest).status ?? 1);
  else if (cmd === 'open-destinations') { unprotectDestinations(c.engine.uid); console.log('The rules for protectedDestinations are removed until AIF starts again.'); }
  else if (cmd === 'agent') {
    const agent = rest.shift(); if (!agent || (rest.length && rest[0] !== '--')) throw new Error('agent needs the agent file, then -- and the command');
    const a = await runAgent(c, path.resolve(agent), { command: rest.slice(1), secret: [at], say: (s) => process.stderr.write(`aif-room: ${s}\n`) }); for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP'] as const) process.on(s, a.stop); process.exit(await a.exit);
  } else throw new Error(`unknown command '${cmd.slice(0, 40)}'`);
} catch (e) { console.error(`aif: refusing to start: ${(e as Error).message}`); process.exit(2); }
